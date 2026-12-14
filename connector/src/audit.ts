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
  // R3 fix: build the chain inside one INSERT so concurrent writers cannot collide on prev_hash.
  // If two inserts still race, retry a few times. An audit failure must never turn the request into a 500.
  for (let attempt = 0; attempt < 5; attempt++) {
    const at = new Date().toISOString();
    try {
      const prev = await db.first<{ row_hash: string }>(`SELECT row_hash FROM audit_log ORDER BY rowid DESC LIMIT 1`);
      const prevHash = prev?.row_hash ?? "";
      const rowHash = await sha256Hex(`${prevHash}\n${at}\n${client}\n${tool}\n${result}`);
      await db.run(
        `INSERT INTO audit_log (at, client_id, tool, result, prev_hash, row_hash)
         SELECT ?, ?, ?, ?, ?, ?
         WHERE ? = COALESCE((SELECT row_hash FROM audit_log ORDER BY rowid DESC LIMIT 1), '')`,
        [at, client, tool, result, prevHash, rowHash, prevHash],
      );
      const head = await db.first<{ row_hash: string }>(`SELECT row_hash FROM audit_log WHERE row_hash = ?`, [rowHash]);
      if (head !== null) return;
    } catch {
      // Another writer appended first. Try again with the new head.
    }
  }
}
