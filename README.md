# SSH MCP Server

Cursor 启动这个 MCP Server 时，会从 `.cursor/mcp.json` 的环境变量读取 SSH 连接信息并自动连接一台远程 Linux 服务器。不需要再调用连接工具，也不需要在对话里重复输入服务器信息。

本次仓库只包含源代码。依赖安装、编译、启动、测试和真实 SSH 连接都还没有做。`dist/index.js` 要等以后执行构建才会出现。

## 目录结构

```text
mcp-ssh/
├── src/
│   ├── index.ts         # 读取环境变量，自动连接，stdio 传输
│   ├── ssh-client.ts    # 单连接、主机密钥校验、命令与 SFTP
│   └── tools.ts         # 5 个 MCP 工具与 Zod 参数校验
├── .cursor/
│   └── mcp.json         # 含登录密码，已加入 .gitignore
├── package.json
├── tsconfig.json
├── .gitignore
└── README.md
```

## 依赖

运行环境：Node.js 20 或更高版本。

| 包 | 用途 |
| --- | --- |
| `@modelcontextprotocol/sdk` `^1.17.0` | MCP SDK v1。使用 `McpServer` 和 `StdioServerTransport` |
| `ssh2` `^1.16.0` | SSH 与 SFTP |
| `zod` `^3.24.2` | 环境变量和工具参数校验 |
| `typescript`、`@types/node`、`@types/ssh2` | 仅用于把 `src/` 编译到 `dist/` |

不使用 MCP SDK v2，也不使用 `@modelcontextprotocol/server`。源代码里没有服务器地址、用户名或密码。

安装并编译（需要你稍后自己执行）：

```bash
npm install
npm run build
```

## 修改 SSH 连接信息

连接信息只放在 `.cursor/mcp.json` 的 `env` 里。把下面几项改成你的服务器：

| 环境变量 | 作用 |
| --- | --- |
| `SSH_HOST` | 服务器 IP 或域名 |
| `SSH_PORT` | SSH 端口 |
| `SSH_USERNAME` | 登录用户名 |
| `SSH_PASSWORD` | 登录密码 |
| `SSH_HOST_FINGERPRINT` | 可选。可信的 SHA256 主机指纹。留空时只接受 `known_hosts` 中的密钥 |

当前配置示例：

```json
{
  "mcpServers": {
    "my-ssh": {
      "command": "node",
      "args": [
        "{项目路径}/dist/index.js"
      ],
      "env": {
        "SSH_HOST": "{服务器ip}",
        "SSH_PORT": "22",
        "SSH_USERNAME": "root",
        "SSH_PASSWORD": "{你的服务器登录密码}",
        "SSH_HOST_FINGERPRINT": ""
      }
    }
  }
}
```

改完后，在 Cursor 里重新加载这个 MCP Server。进程会重新读取环境变量并重新连接。没有单独的服务器 JSON 文件，也没有 `ssh_connect` 工具。

`.cursor/mcp.json` 里有登录密码，已经写入 `.gitignore`。不要把这个文件提交到 Git，也不要把密码发到聊天、截图或日志里。

项目路径如果变了，同时修改 `args` 里的 `dist/index.js` 绝对路径。

## 主机密钥

连接不会无条件接受未知主机。校验顺序：

1. 如果配置了 `SSH_HOST_FINGERPRINT`，它必须与服务器实际指纹一致，否则直接拒绝。
2. 读取 `~/.ssh/known_hosts`、`~/.ssh/known_hosts2` 和 `/etc/ssh/ssh_known_hosts`。支持明文主机和 OpenSSH `|1|` 哈希主机。
3. 密钥与 known_hosts 一致才接受。同一主机的密钥不一致，或密钥已被吊销，都会拒绝。
4. 主机不在 known_hosts 中时，只有 `SSH_HOST_FINGERPRINT` 与服务器一致才允许连接。未知主机的错误里不会带回指纹。

可以先让系统 SSH 记住主机：

```bash
ssh-keyscan -p 22 -H 127.0.0.1 >> ~/.ssh/known_hosts
```

或者查看指纹后填进 `SSH_HOST_FINGERPRINT`：

```bash
ssh-keyscan -p 22 127.0.0.1 | ssh-keygen -lf -
```

输出中的 `SHA256:...` 就是要填写的值。本服务不会修改 `~/.ssh`。

## 五个工具

服务启动时自动连接。连接超时 20 秒。命令执行超时 60 秒。命令输出最多保留 256KB。读写文件最大 1MB。目录最多返回 5000 条。远程路径必须是绝对路径。普通日志写到 stderr，stdout 只用于 MCP 协议。

### ssh_status

无参数。返回地址、端口、用户名和连接状态，不返回密码。

```json
{
  "host": "127.0.0.1",
  "port": 22,
  "username": "root",
  "connected": true,
  "state": "已连接"
}
```

连接失败或断开时，`connected` 为 `false`，并带有不含密码的 `error`。

### ssh_exec

参数 `command` 是一条 Linux 命令。返回 `stdout`、`stderr`、`exitCode`、`signal` 和 `truncated`。命令自身的非零退出码放在 `exitCode` 里。

```json
{
  "command": "uname -a"
}
```

### ssh_read_file

参数 `path` 是远程文件绝对路径。文件不存在时返回 `文件不存在: /绝对路径`。

```json
{
  "path": "/etc/hostname"
}
```

### ssh_write_file

参数 `path` 是远程文件绝对路径，`content` 是新内容。文件不存在时创建，已存在时覆盖。父目录必须已经存在。

```json
{
  "path": "/tmp/hello.txt",
  "content": "hello\n"
}
```

### ssh_list_dir

参数 `path` 是远程目录绝对路径。返回文件名、类型、大小和权限。`type` 取值包括 `file`、`directory`、`symlink`。`mode` 是八进制权限，`permissions` 是 `rwxr-xr-x` 这种形式。目录不存在时返回明确错误。

```json
{
  "path": "/var/log"
}
```

## 在 Cursor 中使用

1. 把 `.cursor/mcp.json` 里的主机、端口、用户名和密码改成真实值。
2. 确认主机密钥已经在 `known_hosts` 中，或者填好 `SSH_HOST_FINGERPRINT`。
3. 执行 `npm install` 和 `npm run build`。
4. 在 Cursor 中启用 `my-ssh`，并在修改配置后重新加载 MCP。
5. 直接让 Cursor 调用 `ssh_status`、`ssh_exec`、`ssh_read_file`、`ssh_write_file` 或 `ssh_list_dir`。

配置缺失时，工具会提示缺少对应环境变量。连接断开时提示重新加载 MCP 服务。这些错误都不包含密码。

## 本次没有做的事

没有执行 `npm install` 或 `npm ci`，没有执行 `npx`，没有编译，没有生成 `dist/`，没有启动 MCP Server，没有跑测试，也没有连接任何真实 SSH 服务器。
