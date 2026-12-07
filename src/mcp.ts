import { createMcpHandler, McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import { isCheckLabel, listChecks, recordCheck, type CheckKv } from "./checks";
import { SERVER_NAME, SERVER_VERSION } from "./version";

const noInput = z.object({}).strict();
const recordCheckInput = z.object({
  label: z.enum(["manual", "routine"]),
}).strict();

function textResult(value: unknown) {
  return {
    content: [{ type: "text" as const, text: JSON.stringify(value) }],
  };
}

export function createProbeServer(store: CheckKv): McpServer {
  const server = new McpServer({
    name: SERVER_NAME,
    version: SERVER_VERSION,
  });

  server.registerTool(
    "ping",
    {
      description: "Return the server time in UTC and the fixed server version. No arguments.",
      inputSchema: noInput,
      annotations: { readOnlyHint: true },
    },
    async () => textResult({ time: new Date().toISOString(), version: SERVER_VERSION }),
  );

  server.registerTool(
    "record_check",
    {
      description: "Store one check. label is manual when a person runs it, or routine when a schedule runs it.",
      inputSchema: recordCheckInput,
    },
    async ({ label }) => {
      if (!isCheckLabel(label)) {
        throw new Error("invalid label");
      }
      await recordCheck(store, label);
      return textResult({ ok: true });
    },
  );

  server.registerTool(
    "list_checks",
    {
      description: "Return the newest 20 stored checks. No arguments.",
      inputSchema: noInput,
      annotations: { readOnlyHint: true },
    },
    async () => textResult({ checks: await listChecks(store) }),
  );

  return server;
}

export function createProbeHandler(store: CheckKv) {
  return createMcpHandler(() => createProbeServer(store));
}
