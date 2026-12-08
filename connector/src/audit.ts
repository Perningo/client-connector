import { CLIENT_ID_PATTERN } from "./text";
import type { Sql } from "./types";

const TOOL_PATTERN = /^[a-z0-9_/-]{1,64}$/;
const RESULTS = new Set(["ok", "rejected", "denied"]);

export async function audit(db: Sql, clientId: string, tool: string, result: "ok" | "rejected" | "denied"): Promise<void> {
  const client = clientId === "" ? "-" : clientId;
  if (client !== "-" && !CLIENT_ID_PATTERN.test(client)) return;
  if (!TOOL_PATTERN.test(tool) || !RESULTS.has(result)) return;
  await db.run(`INSERT INTO audit_log (at, client_id, tool, result) VALUES (?, ?, ?, ?)`, [
    new Date().toISOString(),
    client,
    tool,
    result,
  ]);
}
