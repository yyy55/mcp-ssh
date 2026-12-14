import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { connect as connectTcp, isIP, type Socket } from "node:net";
import { homedir } from "node:os";
import { join, posix } from "node:path";
import type {
  ConnectConfig,
  FileEntry,
  SFTPWrapper,
  Stats,
} from "ssh2";
import { z } from "zod";

const require = createRequire(import.meta.url);
const { Client } = require("ssh2") as typeof import("ssh2");

const CONNECT_TIMEOUT_MS = 20_000;
const EXEC_TIMEOUT_MS = 60_000;
const MAX_OUTPUT_BYTES = 256 * 1024;
const MAX_FILE_BYTES = 1024 * 1024;
const MAX_DIR_ENTRIES = 5_000;

export interface ConnectOptions {
  host: string;
  port?: number;
  username: string;
  password: string;
  hostKeyFingerprint?: string;
}

export interface ExecResult {
  stdout: string;
  stderr: string;
  exitCode: number;
  signal: string | null;
  truncated: boolean;
}

export interface DirEntry {
  name: string;
  type: string;
  size: number;
  mode: string;
  permissions: string;
}

export interface DirListing {
  path: string;
  entries: DirEntry[];
  truncated: boolean;
}

export interface SshStatus {
  host: string;
  port: number | null;
  username: string;
  connected: boolean;
  state: "未连接" | "连接中" | "已连接" | "已断开";
  error?: string;
}

type ConnectionState = "idle" | "connecting" | "connected" | "closed";

interface KnownHostEntry {
  revoked: boolean;
  hosts: string;
  key: Buffer;
}

type HostKeyVerdict =
  | { ok: true; fingerprint: string }
  | { ok: false; message: string };

/**
 * 同一时间只保留一条 SSH 连接。
 * 密码只在 connect 调用期间使用，不写入字段，也不进入状态和日志。
 */
export class SSHClient {
  private client: InstanceType<typeof Client> | null = null;
  private pending: InstanceType<typeof Client> | null = null;
  private abortConnect: ((error: Error) => void) | null = null;
  private sftp: SFTPWrapper | null = null;
  private state: ConnectionState = "idle";
  private endpoint = "";
  private lastError = "";
  private target: { host: string; port: number; username: string } | null = null;

  connect(options: ConnectOptions): Promise<string> {
    if (this.state === "connecting") {
      return Promise.reject(new Error("正在建立 SSH 连接，请稍候再试"));
    }

    const host = normalizeHost(options.host);
    const port = options.port ?? 22;
    const username = normalizeUsername(options.username);
    const password = options.password;
    const hostKeyFingerprint = normalizeFingerprint(options.hostKeyFingerprint);

    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return Promise.reject(new Error("端口无效"));
    }
    if (!password) {
      return Promise.reject(new Error("密码不能为空"));
    }

    this.close();
    this.lastError = "";
    this.target = { host, port, username };
    this.state = "connecting";

    const client = new Client();
    this.pending = client;
    // Node 22 默认 autoSelectFamily。ssh2 不关闭它时，套接字会在 SSH 横幅到达前被拆掉。
    const socket = openTcpSocket(host, port);
    let hostKeyError = "";
    let acceptedFingerprint = "";
    let settled = false;

    return new Promise<string>((resolve, reject) => {
      const fail = (error: Error): void => {
        if (settled) {
          return;
        }
        settled = true;
        this.abortConnect = null;
        if (this.pending === client) {
          this.pending = null;
        }
        this.lastError = sanitizeMessage(error.message);
        if (this.state === "connecting") {
          this.state = "idle";
        }
        try {
          client.end();
        } catch {
          // 连接尚未就绪时关闭失败可以忽略
        }
        socket.destroy();
        reject(error);
      };
      this.abortConnect = fail;

      client.once("ready", () => {
        if (settled) {
          return;
        }
        if (!acceptedFingerprint) {
          fail(new Error("未完成主机密钥校验，已拒绝连接"));
          return;
        }
        settled = true;
        this.abortConnect = null;
        if (this.pending === client) {
          this.pending = null;
        }
        this.client = client;
        this.state = "connected";
        this.lastError = "";
        this.endpoint = `${username}@${host}:${port}`;

        const markClosed = (): void => {
          if (this.client !== client) {
            return;
          }
          this.client = null;
          this.sftp = null;
          this.endpoint = "";
          this.state = "closed";
          this.lastError = "SSH 连接已断开，请重新加载 MCP 服务";
        };
        client.on("error", () => {
          markClosed();
        });
        client.on("close", () => {
          markClosed();
        });

        resolve(
          `已连接到 ${this.endpoint}\n主机密钥指纹: ${acceptedFingerprint}`,
        );
      });

      client.once("error", (error: Error) => {
        const raw = sanitizeMessage(error.message, password);
        if (hostKeyError) {
          fail(new Error(hostKeyError));
          return;
        }
        if (/authentication/i.test(raw)) {
          fail(new Error("认证失败，请检查用户名或密码"));
          return;
        }
        if (/timed out|timeout/i.test(raw)) {
          fail(new Error(`连接超时（${CONNECT_TIMEOUT_MS} 毫秒）`));
          return;
        }
        if (/ECONNREFUSED/.test(raw)) {
          fail(new Error(`无法连接到 ${host}:${port}，连接被拒绝`));
          return;
        }
        if (/ENOTFOUND|EAI_AGAIN|getaddrinfo/i.test(raw)) {
          fail(new Error(`无法解析主机: ${host}`));
          return;
        }
        if (/EHOSTUNREACH|ENETUNREACH|ETIMEDOUT/.test(raw)) {
          fail(new Error(`无法连接到 ${host}:${port}`));
          return;
        }
        if (/connection lost before handshake/i.test(raw)) {
          fail(
            new Error(
              `连接 ${host}:${port} 在 SSH 握手前被断开。请确认该地址的 SSH 端口可访问`,
            ),
          );
          return;
        }
        fail(new Error(`连接失败: ${raw}`));
      });

      try {
        const config: ConnectConfig = {
          sock: socket,
          username,
          password,
          readyTimeout: CONNECT_TIMEOUT_MS,
          keepaliveInterval: 15_000,
          keepaliveCountMax: 3,
          // 只声明一个参数。ssh2 发现函数长度为 2 时会改等异步回调，同步返回值会被忽略。
          hostVerifier: ((key: Buffer): boolean => {
            try {
              if (!Buffer.isBuffer(key)) {
                hostKeyError = "无法读取服务器主机密钥，已拒绝连接";
                return false;
              }
              const verdict = verifyPresentedHostKey(
                host,
                port,
                key,
                hostKeyFingerprint,
              );
              if (!verdict.ok) {
                hostKeyError = verdict.message;
                return false;
              }
              acceptedFingerprint = verdict.fingerprint;
              return true;
            } catch {
              hostKeyError = "校验服务器主机密钥时发生错误，已拒绝连接";
              return false;
            }
          }) as ConnectConfig["hostVerifier"],
        };
        client.connect(config);
      } catch (error) {
        const message = error instanceof Error ? error.message : "连接失败";
        fail(new Error(sanitizeMessage(message, password)));
      }
    });
  }

  noteConfigError(message: string): void {
    this.lastError = sanitizeMessage(message);
    this.state = "idle";
  }

  status(): SshStatus {
    const labels = {
      idle: "未连接",
      connecting: "连接中",
      connected: "已连接",
      closed: "已断开",
    } as const;
    const status: SshStatus = {
      host: this.target?.host ?? "",
      port: this.target?.port ?? null,
      username: this.target?.username ?? "",
      connected: this.state === "connected" && this.client !== null,
      state: labels[this.state],
    };
    if (this.lastError && status.connected === false) {
      status.error = this.lastError;
    }
    return status;
  }

  close(): void {
    const current = this.client ?? this.pending;
    const abort = this.abortConnect;
    this.client = null;
    this.pending = null;
    this.abortConnect = null;
    this.sftp = null;
    this.endpoint = "";
    if (this.state !== "connecting") {
      this.state = "idle";
    }
    if (abort) {
      abort(new Error("SSH 连接已取消"));
    }
    if (!current) {
      return;
    }
    try {
      current.end();
    } catch {
      // 重复关闭时忽略
    }
  }

  async exec(command: string): Promise<ExecResult> {
    if (!command.trim()) {
      throw new Error("命令不能为空");
    }
    if (command.includes("\0")) {
      throw new Error("命令包含非法空字符");
    }

    const client = this.requireClient();
    return new Promise<ExecResult>((resolve, reject) => {
      client.exec(command, (error, stream) => {
        if (error || !stream) {
          reject(asRemoteError(error ?? new Error("无法执行命令")));
          return;
        }

        const stdoutChunks: Buffer[] = [];
        const stderrChunks: Buffer[] = [];
        let stdoutBytes = 0;
        let stderrBytes = 0;
        let truncated = false;
        let settled = false;
        let exitCode: number | null = null;
        let exitSignal: string | null = null;

        const finish = (callback: () => void): void => {
          if (settled) {
            return;
          }
          settled = true;
          clearTimeout(timer);
          callback();
        };
        const rememberStatus = (
          code: number | null,
          signal?: string | null,
        ): void => {
          if (typeof code === "number") {
            exitCode = code;
          }
          if (signal) {
            exitSignal = signal;
          }
        };

        const timer = setTimeout(() => {
          finish(() => {
            try {
              stream.close();
            } catch {
              // 通道可能已经关闭
            }
            reject(new Error(`命令执行超时（${EXEC_TIMEOUT_MS} 毫秒）`));
          });
        }, EXEC_TIMEOUT_MS);

        const channel = stream as unknown as {
          on(event: "data", listener: (chunk: Buffer | string) => void): void;
          on(event: "error", listener: (error: Error) => void): void;
          on(
            event: "exit",
            listener: (code: number | null, signal: string | null) => void,
          ): void;
          on(
            event: "close",
            listener: (code: number | null, signal: string | null) => void,
          ): void;
          stderr: {
            on(event: "data", listener: (chunk: Buffer | string) => void): void;
          };
        };

        channel.on("data", (chunk) => {
          const result = collectChunk(chunk, stdoutChunks, stdoutBytes);
          stdoutBytes = result.total;
          truncated = truncated || result.truncated;
        });
        channel.stderr.on("data", (chunk) => {
          const result = collectChunk(chunk, stderrChunks, stderrBytes);
          stderrBytes = result.total;
          truncated = truncated || result.truncated;
        });
        channel.on("error", (streamError) => {
          finish(() => reject(asRemoteError(streamError)));
        });
        channel.on("exit", (code, signal) => {
          rememberStatus(code, signal);
        });
        channel.on("close", (code, signal) => {
          rememberStatus(code, signal);
          finish(() => {
            resolve({
              stdout: Buffer.concat(stdoutChunks).toString("utf8"),
              stderr: Buffer.concat(stderrChunks).toString("utf8"),
              exitCode: exitCode ?? 0,
              signal: exitSignal,
              truncated,
            });
          });
        });
      });
    });
  }

  async readFile(remotePath: string): Promise<string> {
    const path = assertAbsolutePath(remotePath);
    const sftp = await this.getSftp();
    let stats: Stats;
    try {
      stats = await sftpStat(sftp, path);
    } catch (error) {
      throw describeSftpError(error, path, "read");
    }
    if (isDirectory(stats)) {
      throw new Error(`路径是目录: ${path}`);
    }
    if (stats.size > MAX_FILE_BYTES) {
      throw new Error(`文件超过限制（最大 ${MAX_FILE_BYTES} 字节）: ${path}`);
    }

    try {
      const data = await readBounded(sftp, path, MAX_FILE_BYTES);
      return data.toString("utf8");
    } catch (error) {
      if (error instanceof Error && error.message.startsWith("文件超过限制")) {
        throw error;
      }
      throw describeSftpError(error, path, "read");
    }
  }

  async writeFile(remotePath: string, content: string): Promise<string> {
    const path = assertAbsolutePath(remotePath);
    const byteLength = Buffer.byteLength(content, "utf8");
    if (byteLength > MAX_FILE_BYTES) {
      throw new Error(`内容超过限制（最大 ${MAX_FILE_BYTES} 字节）`);
    }

    const sftp = await this.getSftp();
    try {
      const stats = await sftpStat(sftp, path);
      if (isDirectory(stats)) {
        throw new Error(`路径是目录: ${path}`);
      }
    } catch (error) {
      if (error instanceof Error && error.message.startsWith("路径是目录")) {
        throw error;
      }
      if (!isNotFound(error)) {
        throw describeSftpError(error, path, "write");
      }
    }

    try {
      await sftpWriteFile(sftp, path, content);
    } catch (error) {
      throw describeSftpError(error, path, "write");
    }
    return `已写入 ${path}（${byteLength} 字节）`;
  }

  async listDir(remotePath: string): Promise<DirListing> {
    const path = assertAbsolutePath(remotePath);
    const sftp = await this.getSftp();
    let stats: Stats;
    try {
      stats = await sftpStat(sftp, path);
    } catch (error) {
      throw describeSftpError(error, path, "list");
    }
    if (!isDirectory(stats)) {
      throw new Error(`不是目录: ${path}`);
    }

    let entries: FileEntry[];
    try {
      entries = await sftpReadDir(sftp, path);
    } catch (error) {
      throw describeSftpError(error, path, "list");
    }

    const truncated = entries.length > MAX_DIR_ENTRIES;
    const visible = truncated ? entries.slice(0, MAX_DIR_ENTRIES) : entries;
    const mapped = visible.map((entry) => {
      const mode = entry.attrs?.mode ?? 0;
      return {
        name: entry.filename,
        type: entryType(mode),
        size: entry.attrs?.size ?? 0,
        mode: formatMode(mode),
        permissions: symbolicMode(mode),
      };
    });
    mapped.sort((left, right) => left.name.localeCompare(right.name));
    return { path, entries: mapped, truncated };
  }

  private requireClient(): InstanceType<typeof Client> {
    if (this.state === "connecting") {
      throw new Error("正在建立 SSH 连接，请稍候再试");
    }
    if (this.state === "connected" && this.client) {
      return this.client;
    }
    if (this.lastError) {
      throw new Error(this.lastError);
    }
    if (this.state === "closed") {
      throw new Error("SSH 连接已断开，请重新加载 MCP 服务");
    }
    throw new Error("尚未建立 SSH 连接，请检查 MCP 环境变量中的 SSH 配置");
  }

  private async getSftp(): Promise<SFTPWrapper> {
    if (this.sftp) {
      return this.sftp;
    }
    const client = this.requireClient();
    let sftp: SFTPWrapper;
    try {
      sftp = await openSftp(client);
    } catch (error) {
      throw asRemoteError(error);
    }
    if (this.client !== client || this.state !== "connected") {
      try {
        sftp.end();
      } catch {
        // 连接已断开时忽略
      }
      throw new Error("SSH 连接已断开，请重新加载 MCP 服务");
    }
    this.sftp = sftp;
    sftp.on("close", () => {
      if (this.sftp === sftp) {
        this.sftp = null;
      }
    });
    sftp.on("error", () => {
      if (this.sftp === sftp) {
        this.sftp = null;
      }
    });
    return sftp;
  }
}

function openTcpSocket(host: string, port: number): Socket {
  const family = isIP(host);
  return connectTcp({
    host,
    port,
    autoSelectFamily: false,
    ...(family === 4 || family === 6 ? { family } : {}),
  });
}

function normalizeHost(host: string): string {
  const trimmed = host.trim();
  const value =
    trimmed.startsWith("[") && trimmed.endsWith("]")
      ? trimmed.slice(1, -1)
      : trimmed;
  if (!value || value.length > 253 || !/^[A-Za-z0-9._:-]+$/.test(value)) {
    throw new Error("主机地址无效");
  }
  return value;
}

function normalizeUsername(username: string): string {
  const value = username.trim();
  if (!value || value.length > 64 || !/^[A-Za-z0-9._-]+$/.test(value)) {
    throw new Error("用户名无效");
  }
  return value;
}

function normalizeFingerprint(value: string | undefined): string | undefined {
  if (value === undefined) {
    return undefined;
  }
  const trimmed = value.trim();
  if (!/^(SHA256:)?[A-Za-z0-9+/]+={0,2}$/i.test(trimmed)) {
    throw new Error("SSH_HOST_FINGERPRINT 格式无效，应为 SHA256:<base64>");
  }
  return trimmed;
}

const sshEnvSchema = z.object({
  SSH_HOST: z
    .string({
      required_error: "缺少环境变量 SSH_HOST",
      invalid_type_error: "缺少环境变量 SSH_HOST",
    })
    .trim()
    .min(1, "缺少环境变量 SSH_HOST"),
  SSH_PORT: z
    .string({
      required_error: "缺少环境变量 SSH_PORT",
      invalid_type_error: "缺少环境变量 SSH_PORT",
    })
    .trim()
    .min(1, "缺少环境变量 SSH_PORT")
    .regex(/^[0-9]+$/, "SSH_PORT 必须是 1 到 65535 的整数"),
  SSH_USERNAME: z
    .string({
      required_error: "缺少环境变量 SSH_USERNAME",
      invalid_type_error: "缺少环境变量 SSH_USERNAME",
    })
    .trim()
    .min(1, "缺少环境变量 SSH_USERNAME"),
  SSH_PASSWORD: z
    .string({
      required_error: "缺少环境变量 SSH_PASSWORD",
      invalid_type_error: "缺少环境变量 SSH_PASSWORD",
    })
    .min(1, "缺少环境变量 SSH_PASSWORD"),
});

export function readSshConfig(env: NodeJS.ProcessEnv): ConnectOptions {
  const parsed = sshEnvSchema.safeParse({
    SSH_HOST: env.SSH_HOST,
    SSH_PORT: env.SSH_PORT,
    SSH_USERNAME: env.SSH_USERNAME,
    SSH_PASSWORD: env.SSH_PASSWORD,
  });
  if (!parsed.success) {
    const messages = parsed.error.issues.map((issue) => issue.message);
    throw new Error([...new Set(messages)].join("；"));
  }

  const port = Number(parsed.data.SSH_PORT);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error("SSH_PORT 必须是 1 到 65535 的整数");
  }

  let host = "";
  try {
    host = normalizeHost(parsed.data.SSH_HOST);
  } catch {
    throw new Error("环境变量 SSH_HOST 无效");
  }

  let username = "";
  try {
    username = normalizeUsername(parsed.data.SSH_USERNAME);
  } catch {
    throw new Error("环境变量 SSH_USERNAME 无效");
  }

  const fingerprintText = env.SSH_HOST_FINGERPRINT?.trim();
  let hostKeyFingerprint: string | undefined;
  if (fingerprintText) {
    try {
      hostKeyFingerprint = normalizeFingerprint(fingerprintText);
    } catch {
      throw new Error("环境变量 SSH_HOST_FINGERPRINT 格式无效，应为 SHA256:<base64>");
    }
  }

  return {
    host,
    port,
    username,
    password: parsed.data.SSH_PASSWORD,
    hostKeyFingerprint,
  };
}

function assertAbsolutePath(input: string): string {
  const path = input.trim();
  if (!path) {
    throw new Error("路径不能为空");
  }
  if (path.includes("\0")) {
    throw new Error("路径包含非法空字符");
  }
  if (!path.startsWith("/")) {
    throw new Error(`必须使用绝对路径: ${path}`);
  }
  const normalized = posix.normalize(path);
  if (!normalized.startsWith("/")) {
    throw new Error(`路径无效: ${path}`);
  }
  return normalized;
}

function sanitizeMessage(message: string, secret?: string): string {
  let output = message.replace(/password\s*[=:]\s*\S+/gi, "password=***");
  if (secret) {
    output = output.split(secret).join("***");
  }
  return output;
}

function asRemoteError(error: unknown): Error {
  if (
    error instanceof Error &&
    (error.message.startsWith("尚未建立") ||
      error.message.startsWith("SSH 连接已断开") ||
      error.message.startsWith("正在建立") ||
      error.message.startsWith("缺少环境变量") ||
      error.message.startsWith("环境变量 "))
  ) {
    return error;
  }
  const message = error instanceof Error ? error.message : "";
  if (
    /not connected|connection lost|no response|unable to exec|socket hang up|ECONNRESET|EPIPE/i.test(
      message,
    )
  ) {
    return new Error("SSH 连接已断开，请重新加载 MCP 服务");
  }
  if (error instanceof Error && error.message) {
    return new Error(sanitizeMessage(error.message));
  }
  return new Error("远程操作失败");
}

function collectChunk(
  chunk: Buffer | string,
  chunks: Buffer[],
  total: number,
): { total: number; truncated: boolean } {
  if (total >= MAX_OUTPUT_BYTES) {
    return { total, truncated: true };
  }
  const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
  const remaining = MAX_OUTPUT_BYTES - total;
  if (buffer.length > remaining) {
    chunks.push(buffer.subarray(0, remaining));
    return { total: total + remaining, truncated: true };
  }
  chunks.push(buffer);
  return { total: total + buffer.length, truncated: false };
}

function openSftp(client: InstanceType<typeof Client>): Promise<SFTPWrapper> {
  return new Promise((resolve, reject) => {
    client.sftp((error, sftp) => {
      if (error || !sftp) {
        reject(error ?? new Error("无法打开 SFTP 通道"));
        return;
      }
      resolve(sftp);
    });
  });
}

function sftpStat(sftp: SFTPWrapper, path: string): Promise<Stats> {
  return new Promise((resolve, reject) => {
    sftp.stat(path, (error, stats) => {
      if (error || !stats) {
        reject(error ?? new Error("无法读取文件属性"));
        return;
      }
      resolve(stats);
    });
  });
}

function sftpReadDir(sftp: SFTPWrapper, path: string): Promise<FileEntry[]> {
  return new Promise((resolve, reject) => {
    sftp.readdir(path, (error, list) => {
      if (error || !list) {
        reject(error ?? new Error("无法读取目录"));
        return;
      }
      resolve(list);
    });
  });
}

function sftpWriteFile(
  sftp: SFTPWrapper,
  path: string,
  content: string,
): Promise<void> {
  return new Promise((resolve, reject) => {
    sftp.writeFile(
      path,
      content,
      { encoding: "utf8", mode: 0o644, flag: "w" },
      (error) => {
        if (error) {
          reject(error);
          return;
        }
        resolve();
      },
    );
  });
}

function readBounded(
  sftp: SFTPWrapper,
  path: string,
  maxBytes: number,
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;
    const stream = sftp.createReadStream(path);
    const fail = (error: Error): void => {
      if (settled) {
        return;
      }
      settled = true;
      reject(error);
    };
    stream.on("data", (chunk: Buffer | string) => {
      const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      total += buffer.length;
      if (total > maxBytes) {
        stream.destroy();
        fail(new Error(`文件超过限制（最大 ${maxBytes} 字节）: ${path}`));
        return;
      }
      chunks.push(buffer);
    });
    stream.on("error", (error: Error) => fail(error));
    stream.on("end", () => {
      if (settled) {
        return;
      }
      settled = true;
      resolve(Buffer.concat(chunks));
    });
  });
}

function sftpCode(error: unknown): number | undefined {
  if (typeof error === "object" && error !== null && "code" in error) {
    const code = (error as { code?: unknown }).code;
    if (typeof code === "number") {
      return code;
    }
  }
  return undefined;
}

function isNotFound(error: unknown): boolean {
  if (sftpCode(error) === 2) {
    return true;
  }
  const message = error instanceof Error ? error.message : "";
  return /no such file/i.test(message);
}

function describeSftpError(
  error: unknown,
  path: string,
  action: "read" | "write" | "list",
): Error {
  if (error instanceof Error) {
    if (
      error.message.startsWith("文件超过限制") ||
      error.message.startsWith("路径是目录") ||
      error.message.startsWith("不是目录") ||
      error.message.startsWith("尚未建立") ||
      error.message.startsWith("SSH 连接已断开")
    ) {
      return error;
    }
  }
  if (isNotFound(error)) {
    if (action === "list") {
      return new Error(`目录不存在: ${path}`);
    }
    if (action === "read") {
      return new Error(`文件不存在: ${path}`);
    }
    return new Error(`路径不存在或父目录不存在: ${path}`);
  }
  const message = error instanceof Error ? error.message : "";
  if (sftpCode(error) === 3 || /permission denied/i.test(message)) {
    return new Error(`权限不足: ${path}`);
  }
  if (/not a directory/i.test(message)) {
    return new Error(`不是目录: ${path}`);
  }
  if (/is a directory/i.test(message)) {
    return new Error(`路径是目录: ${path}`);
  }
  const remote = asRemoteError(error);
  if (remote.message.startsWith("SSH 连接已断开")) {
    return remote;
  }
  const actionText =
    action === "read" ? "读取失败" : action === "write" ? "写入失败" : "列目录失败";
  return new Error(`${actionText}: ${path}（${sanitizeMessage(message || remote.message)}）`);
}

function isDirectory(stats: Stats): boolean {
  if (typeof stats.isDirectory === "function") {
    return stats.isDirectory();
  }
  return ((stats.mode ?? 0) & 0o170000) === 0o040000;
}

function entryType(mode: number): string {
  switch (mode & 0o170000) {
    case 0o140000:
      return "socket";
    case 0o120000:
      return "symlink";
    case 0o100000:
      return "file";
    case 0o060000:
      return "block";
    case 0o040000:
      return "directory";
    case 0o020000:
      return "char";
    case 0o010000:
      return "fifo";
    default:
      return "unknown";
  }
}

function formatMode(mode: number): string {
  const text = (mode & 0o7777).toString(8);
  return text.length >= 3 ? text : text.padStart(3, "0");
}

function symbolicMode(mode: number): string {
  const flags: Array<[number, string]> = [
    [0o400, "r"],
    [0o200, "w"],
    [0o100, "x"],
    [0o040, "r"],
    [0o020, "w"],
    [0o010, "x"],
    [0o004, "r"],
    [0o002, "w"],
    [0o001, "x"],
  ];
  return flags.map(([bit, char]) => ((mode & bit) === 0 ? "-" : char)).join("");
}

function knownHostFiles(): string[] {
  const home = homedir();
  return [
    join(home, ".ssh", "known_hosts"),
    join(home, ".ssh", "known_hosts2"),
    "/etc/ssh/ssh_known_hosts",
  ];
}

function loadKnownHosts(): KnownHostEntry[] {
  const entries: KnownHostEntry[] = [];
  for (const file of knownHostFiles()) {
    if (!existsSync(file)) {
      continue;
    }
    let content = "";
    try {
      content = readFileSync(file, "utf8");
    } catch {
      continue;
    }
    for (const rawLine of content.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith("#")) {
        continue;
      }
      const parts = line.split(/\s+/);
      let index = 0;
      let revoked = false;
      const marker = parts[0];
      if (marker?.startsWith("@")) {
        if (marker !== "@revoked") {
          continue;
        }
        revoked = true;
        index = 1;
      }
      const hosts = parts[index];
      const keyText = parts[index + 2];
      if (!hosts || !keyText) {
        continue;
      }
      const key = Buffer.from(keyText, "base64");
      if (key.length === 0) {
        continue;
      }
      entries.push({ revoked, hosts, key });
    }
  }
  return entries;
}

function hostTokens(host: string, port: number): string[] {
  if (port === 22) {
    return [host, `[${host}]:22`];
  }
  return [`[${host}]:${port}`];
}

function hashedHostMatches(pattern: string, token: string): boolean {
  const matched = /^\|1\|([^|]+)\|([^|]+)$/.exec(pattern);
  if (!matched) {
    return false;
  }
  const salt = Buffer.from(matched[1] ?? "", "base64");
  const expected = Buffer.from(matched[2] ?? "", "base64");
  if (salt.length === 0 || expected.length === 0) {
    return false;
  }
  const actual = createHmac("sha1", salt).update(token).digest();
  if (actual.length !== expected.length) {
    return false;
  }
  return timingSafeEqual(actual, expected);
}

function entryMatchesHost(hostsField: string, host: string, port: number): boolean {
  const tokens = hostTokens(host, port);
  for (const pattern of hostsField.split(",")) {
    if (!pattern || pattern.startsWith("!")) {
      continue;
    }
    if (pattern.startsWith("|1|")) {
      if (tokens.some((token) => hashedHostMatches(pattern, token))) {
        return true;
      }
      continue;
    }
    if (tokens.includes(pattern)) {
      return true;
    }
  }
  return false;
}

function sameKey(left: Buffer, right: Buffer): boolean {
  if (left.length !== right.length) {
    return false;
  }
  return timingSafeEqual(left, right);
}

function sha256Fingerprint(key: Buffer): string {
  const digest = createHash("sha256").update(key).digest("base64").replace(/=+$/, "");
  return `SHA256:${digest}`;
}

function fingerprintsEqual(provided: string, actual: string): boolean {
  const left = provided.trim().replace(/^SHA256:/i, "").replace(/=+$/, "");
  const right = actual.trim().replace(/^SHA256:/i, "").replace(/=+$/, "");
  const leftBuffer = Buffer.from(left);
  const rightBuffer = Buffer.from(right);
  if (leftBuffer.length === 0 || leftBuffer.length !== rightBuffer.length) {
    return false;
  }
  return timingSafeEqual(leftBuffer, rightBuffer);
}

function verifyPresentedHostKey(
  host: string,
  port: number,
  key: Buffer,
  expectedFingerprint: string | undefined,
): HostKeyVerdict {
  const fingerprint = sha256Fingerprint(key);
  if (expectedFingerprint && !fingerprintsEqual(expectedFingerprint, fingerprint)) {
    return {
      ok: false,
      message: `环境变量 SSH_HOST_FINGERPRINT 与服务器主机密钥不符，已拒绝连接: ${host}:${port}`,
    };
  }

  let sawDifferentKey = false;
  let matched = false;
  let revoked = false;
  for (const entry of loadKnownHosts()) {
    if (!entryMatchesHost(entry.hosts, host, port)) {
      continue;
    }
    if (!sameKey(entry.key, key)) {
      sawDifferentKey = true;
      continue;
    }
    if (entry.revoked) {
      revoked = true;
      continue;
    }
    matched = true;
  }

  if (revoked && !matched) {
    return {
      ok: false,
      message: `服务器主机密钥已被吊销，已拒绝连接: ${host}:${port}。服务器指纹 ${fingerprint}`,
    };
  }
  if (matched) {
    return { ok: true, fingerprint };
  }
  if (sawDifferentKey) {
    return {
      ok: false,
      message: `服务器主机密钥与 known_hosts 不一致，已拒绝连接: ${host}:${port}。服务器指纹 ${fingerprint}`,
    };
  }
  if (expectedFingerprint) {
    return { ok: true, fingerprint };
  }
  return {
    ok: false,
    message: `未知的服务器主机密钥，已拒绝连接: ${host}:${port}。请先把该主机写入 ~/.ssh/known_hosts，或在 MCP 环境变量 SSH_HOST_FINGERPRINT 中填写已经核对过的 SHA256 指纹`,
  };
}
