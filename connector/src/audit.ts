import { sha256Hex } from "./auth";
import { CLIENT_ID_PATTERN } from "./text";
import type { Sql } from "./types";

const TOOL_PATTERN = /^[a-z0-9_/-]{1,64}$/;
const RESULTS = new Set(["ok", "rejected", "denied"]);
const heads = new WeakMap<object, string>();

export async function audit(db: Sql, clientId: string, tool: string, result: "ok" | "rejected" | "denied"): Promise<void> {
  const client = clientId === "" ? "-" : clientId;
  if (client !== "-" && !CLIENT_ID_PATTERN.test(client)) return;
  if (!TOOL_PATTERN.test(tool) || !RESULTS.has(result)) return;
  const prev = await db.first<{ row_hash: string }>(`SELECT row_hash FROM audit_log ORDER BY rowid DESC LIMIT 1`);
  const prevHash = prev?.row_hash ?? "";
  const remembered = heads.get(db.source);
  if (remembered !== undefined && remembered !== prevHash) return;
  const at = new Date().toISOString();
  const rowHash = await sha256Hex(`${prevHash}\n${at}\n${client}\n${tool}\n${result}`);
  await db.run(
    `INSERT INTO audit_log (at, client_id, tool, result, prev_hash, row_hash) VALUES (?, ?, ?, ?, ?, ?)`,
    [at, client, tool, result, prevHash, rowHash],
  );
  heads.set(db.source, rowHash);
}
