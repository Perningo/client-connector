import { createMcpHandler, McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import { acknowledgeItem, acknowledgeUpdate, listApprovedUpdates, listUnreadItems, postItem, saveHealthReport } from "./db";
import { parseHealthReport, healthInputSchema } from "./health";
import { HASH_PATTERN, UUID_PATTERN } from "./text";
import { allowsMailbox, allowsUpdates, type ClientRecord, type Sql } from "./types";
import { SERVER_NAME, SERVER_VERSION } from "./version";

const noInput = z.object({}).strict();
const uuid = z.string().regex(UUID_PATTERN);
const hash = z.string().regex(HASH_PATTERN);

function textResult(value: unknown) {
  return { content: [{ type: "text" as const, text: JSON.stringify(value) }] };
}

function toolError(code: string) {
  return { content: [{ type: "text" as const, text: JSON.stringify({ ok: false, error: code }) }], isError: true as const };
}

export function createConnectorServer(db: Sql, client: ClientRecord): McpServer {
  const server = new McpServer({ name: SERVER_NAME, version: SERVER_VERSION });

  if (allowsUpdates(client.access)) {
    server.registerTool(
      "get_approved_updates",
      {
        description: "Return updates approved for this client. Each item has id, version, summary, text, and hash. No arguments.",
        inputSchema: noInput,
        annotations: { readOnlyHint: true },
      },
      async () => textResult({ updates: await listApprovedUpdates(db, client.id) }),
    );

    server.registerTool(
      "acknowledge_update",
      {
        description: "Record applied, declined, or failed for one update id and the hash returned with that update.",
        inputSchema: z.object({
          id: uuid,
          hash,
          status: z.enum(["applied", "declined", "failed"]),
        }).strict(),
      },
      async ({ id, hash: contentHash, status }) => {
        const result = await acknowledgeUpdate(db, client, id, contentHash, status);
        return result === "ok" ? textResult({ ok: true }) : toolError(result);
      },
    );

    server.registerTool(
      "submit_health_report",
      {
        description: "Store one health report using the fixed fields only. No notes.",
        inputSchema: healthInputSchema(client),
      },
      async (input) => {
        const report = parseHealthReport(client, input);
        if (report === null) return toolError("invalid");
        await saveHealthReport(db, client.id, report);
        return textResult({ ok: true });
      },
    );
  }

  if (allowsMailbox(client.access)) {
    server.registerTool(
      "post_item",
      {
        description:
          "Store one mailbox item. hash is the lowercase hex SHA-256 of type, a newline, title, a newline, and body.",
        inputSchema: z.object({
          type: z.enum(["spec", "code", "request", "review"]),
          title: z.string().min(1).max(180),
          body: z.string().min(1).max(4096),
          hash,
        }).strict(),
      },
      async ({ type, title, body, hash: contentHash }) => {
        const result = await postItem(db, client, { type, title, body, hash: contentHash });
        if (result === "rejected" || result === "hash_mismatch" || result === "not_found") return toolError(result);
        return textResult({ ok: true, id: result });
      },
    );

    server.registerTool(
      "list_items",
      {
        description: "Return unread mailbox items from other identities. No arguments.",
        inputSchema: noInput,
        annotations: { readOnlyHint: true },
      },
      async () => textResult({ items: await listUnreadItems(db, client.id) }),
    );

    server.registerTool(
      "acknowledge_item",
      {
        description: "Record read, reviewed, or declined for one item id and the hash returned with that item.",
        inputSchema: z.object({
          id: uuid,
          hash,
          status: z.enum(["read", "reviewed", "declined"]),
        }).strict(),
      },
      async ({ id, hash: contentHash, status }) => {
        const result = await acknowledgeItem(db, client, id, contentHash, status);
        return result === "ok" ? textResult({ ok: true }) : toolError(result);
      },
    );
  }

  return server;
}

export function createConnectorHandler(db: Sql, client: ClientRecord) {
  return createMcpHandler(() => createConnectorServer(db, client));
}
