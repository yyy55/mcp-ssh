import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { SSHClient } from "./ssh-client.js";

type ToolResult = {
  content: Array<{ type: "text"; text: string }>;
  isError?: boolean;
};

function ok(text: string): ToolResult {
  return { content: [{ type: "text", text }] };
}

function fail(text: string): ToolResult {
  return { content: [{ type: "text", text }], isError: true };
}

function errorText(error: unknown): string {
  if (error instanceof Error && error.message) {
    return error.message;
  }
  if (typeof error === "string" && error) {
    return error;
  }
  return "操作失败";
}

export function registerTools(server: McpServer, ssh: SSHClient): void {
  server.registerTool(
    "ssh_status",
    {
      title: "查看 SSH 连接状态",
      description:
        "查看启动时自动建立的 SSH 连接状态。返回服务器地址、端口、用户名和连接状态，不返回密码。",
      inputSchema: {},
    },
    async (): Promise<ToolResult> => {
      return ok(JSON.stringify(ssh.status(), null, 2));
    },
  );

  server.registerTool(
    "ssh_exec",
    {
      title: "执行远程命令",
      description:
        "在启动时建立的 SSH 连接上执行一条 Linux 命令，返回 stdout、stderr 和 exitCode。命令执行超时时间为 60 秒。连接不存在或已断开时返回错误。",
      inputSchema: {
        command: z
          .string({
            required_error: "缺少 command",
            invalid_type_error: "command 必须是字符串",
          })
          .min(1, "命令不能为空")
          .max(100_000, "命令过长")
          .describe("要执行的 Linux 命令"),
      },
    },
    async (args): Promise<ToolResult> => {
      try {
        const result = await ssh.exec(args.command);
        return ok(JSON.stringify(result, null, 2));
      } catch (error) {
        return fail(errorText(error));
      }
    },
  );

  server.registerTool(
    "ssh_read_file",
    {
      title: "读取远程文件",
      description:
        "读取远程 Linux 服务器上的文本文件。path 必须是绝对路径。文件不存在、路径是目录或文件超过 1MB 时返回错误。",
      inputSchema: {
        path: z
          .string({
            required_error: "缺少 path",
            invalid_type_error: "path 必须是字符串",
          })
          .min(1, "路径不能为空")
          .max(4096, "路径过长")
          .describe("远程文件绝对路径"),
      },
    },
    async (args): Promise<ToolResult> => {
      try {
        const content = await ssh.readFile(args.path);
        return ok(content);
      } catch (error) {
        return fail(errorText(error));
      }
    },
  );

  server.registerTool(
    "ssh_write_file",
    {
      title: "写入远程文件",
      description:
        "创建或覆盖远程 Linux 服务器上的文本文件。path 必须是绝对路径。文件不存在时创建，已存在时覆盖。父目录必须已经存在。内容上限为 1MB。",
      inputSchema: {
        path: z
          .string({
            required_error: "缺少 path",
            invalid_type_error: "path 必须是字符串",
          })
          .min(1, "路径不能为空")
          .max(4096, "路径过长")
          .describe("远程文件绝对路径"),
        content: z
          .string({
            required_error: "缺少 content",
            invalid_type_error: "content 必须是字符串",
          })
          .max(1_048_576, "内容超过 1MB 限制")
          .describe("要写入的文件内容，已存在的文件会被覆盖"),
      },
    },
    async (args): Promise<ToolResult> => {
      try {
        const message = await ssh.writeFile(args.path, args.content);
        return ok(message);
      } catch (error) {
        return fail(errorText(error));
      }
    },
  );

  server.registerTool(
    "ssh_list_dir",
    {
      title: "列出远程目录",
      description:
        "列出远程目录中的条目，返回文件名、类型、大小和权限。path 必须是绝对路径。目录不存在时返回错误。",
      inputSchema: {
        path: z
          .string({
            required_error: "缺少 path",
            invalid_type_error: "path 必须是字符串",
          })
          .min(1, "路径不能为空")
          .max(4096, "路径过长")
          .describe("远程目录绝对路径"),
      },
    },
    async (args): Promise<ToolResult> => {
      try {
        const listing = await ssh.listDir(args.path);
        return ok(JSON.stringify(listing, null, 2));
      } catch (error) {
        return fail(errorText(error));
      }
    },
  );
}
