import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { readSshConfig, SSHClient } from "./ssh-client.js";
import { registerTools } from "./tools.js";

async function main(): Promise<void> {
  const ssh = new SSHClient();
  const server = new McpServer({
    name: "ssh-mcp-server",
    version: "1.0.0",
  });
  registerTools(server, ssh);

  let closing = false;
  const shutdown = (): void => {
    if (closing) {
      return;
    }
    closing = true;
    ssh.close();
  };

  process.on("SIGINT", () => {
    shutdown();
    process.exit(0);
  });
  process.on("SIGTERM", () => {
    shutdown();
    process.exit(0);
  });
  process.on("exit", () => {
    shutdown();
  });
  process.stdin.on("close", () => {
    shutdown();
    process.exit(0);
  });
  process.on("uncaughtException", (error: Error) => {
    console.error(`未捕获的异常: ${error.message}`);
    shutdown();
    process.exit(1);
  });
  process.on("unhandledRejection", (error: unknown) => {
    const message = error instanceof Error ? error.message : "未知错误";
    console.error(`未处理的异常: ${message}`);
    shutdown();
    process.exit(1);
  });

  try {
    const options = readSshConfig(process.env);
    try {
      await ssh.connect(options);
      console.error(
        `SSH 已连接: ${options.username}@${options.host}:${options.port}`,
      );
    } catch (error) {
      const message = error instanceof Error ? error.message : "SSH 连接失败";
      console.error(`SSH 连接失败: ${message.split(options.password).join("***")}`);
    } finally {
      options.password = "";
    }
  } catch (error) {
    const message = error instanceof Error ? error.message : "SSH 配置无效";
    ssh.noteConfigError(message);
    console.error(message);
  }

  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((error: unknown) => {
  const message = error instanceof Error ? error.message : "MCP 服务启动失败";
  console.error(`MCP 服务启动失败: ${message}`);
  process.exit(1);
});
