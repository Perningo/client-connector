import { sha256Hex, timingSafeEqualHex } from "./auth";
import type { HealthReport } from "./health";
import { checkLine, checkText, itemHashMaterial, updateHashMaterial } from "./text";
import { allowsMailbox, allowsUpdates, type ClientRecord, type Sql } from "./types";
import { LIST_LIMIT, MAX_TEXT_BYTES } from "./version";

interface ClientRow {
  id: string;
  access: string;
  paused: number;
  bot_labels: string;
  routine_ids: string;
  connector_ids: string;
}

interface UpdateRow {
  id: string;
  version: string;
  summary: string;
  body: string;
  content_sha256: string;
}

interface ItemRow {
  id: string;
  author_id: string;
  type: string;
  title: string;
  body: string;
  content_sha256: string;
}

export interface PublicUpdate {
  id: string;
  version: string;
  summary: string;
  text: string;
  hash: string;
}

export interface PublicItem {
  id: string;
  from: string;
  type: string;
  title: string;
  text: string;
  hash: string;
}

const ACCESS = new Set(["updates", "mailbox", "both"]);

function parseSlugList(raw: string): string[] | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!Array.isArray(parsed) || !parsed.every((item) => typeof item === "string")) return null;
  return parsed;
}

export function clientFromRow(row: ClientRow): ClientRecord | null {
  if (!ACCESS.has(row.access)) return null;
  const botLabels = parseSlugList(row.bot_labels);
  const routineIds = parseSlugList(row.routine_ids);
  const connectorIds = parseSlugList(row.connector_ids);
  if (botLabels === null || routineIds === null || connectorIds === null) return null;
  return {
    id: row.id,
    access: row.access as ClientRecord["access"],
    paused: row.paused !== 0,
    botLabels,
    routineIds,
    connectorIds,
  };
}

export async function findClientByTokenHash(db: Sql, tokenHash: string): Promise<ClientRecord | "invalid" | null> {
  const row = await db.first<ClientRow>(
    `SELECT c.id, c.access, c.paused, c.bot_labels, c.routine_ids, c.connector_ids
     FROM tokens t
     JOIN clients c ON c.id = t.client_id
     WHERE t.token_sha256 = ? AND t.revoked_at IS NULL`,
    [tokenHash],
  );
  if (row === null) return null;
  return clientFromRow(row) ?? "invalid";
}

export async function logCall(db: Sql, clientId: string, tool: string, updateVersion: string | null): Promise<void> {
  await db.run(`INSERT INTO call_log (at, client_id, tool, update_version) VALUES (?, ?, ?, ?)`, [
    new Date().toISOString(),
    clientId,
    tool,
    updateVersion,
  ]);
}

async function hashMatches(material: string, stored: string): Promise<boolean> {
  if (new TextEncoder().encode(material).byteLength > MAX_TEXT_BYTES) return false;
  return timingSafeEqualHex(await sha256Hex(material), stored);
}

export async function listApprovedUpdates(db: Sql, clientId: string): Promise<PublicUpdate[]> {
  const rows = await db.all<UpdateRow>(
    `SELECT u.id, u.version, u.summary, u.body, u.content_sha256
     FROM updates u
     JOIN update_targets t ON t.update_id = u.id AND t.client_id = ?
     WHERE NOT EXISTS (
       SELECT 1 FROM update_acks a
       WHERE a.update_id = u.id
         AND a.client_id = ?
         AND a.content_sha256 = u.content_sha256
         AND a.status IN ('applied', 'declined')
     )
     ORDER BY u.created_at ASC
     LIMIT ?`,
    [clientId, clientId, LIST_LIMIT],
  );
  const updates: PublicUpdate[] = [];
  for (const row of rows) {
    if (checkLine("update", row.summary) !== null || checkText("update", row.body) !== null) continue;
    if (!(await hashMatches(updateHashMaterial(row.version, row.summary, row.body), row.content_sha256))) continue;
    updates.push({ id: row.id, version: row.version, summary: row.summary, text: row.body, hash: row.content_sha256 });
  }
  await logCall(db, clientId, "get_approved_updates", updates[0]?.version ?? null);
  return updates;
}

export async function acknowledgeUpdate(
  db: Sql,
  client: ClientRecord,
  id: string,
  hash: string,
  status: "applied" | "declined" | "failed",
): Promise<"ok" | "not_found" | "hash_mismatch"> {
  if (!allowsUpdates(client.access)) return "not_found";
  const row = await db.first<UpdateRow>(
    `SELECT u.id, u.version, u.summary, u.body, u.content_sha256
     FROM updates u
     JOIN update_targets t ON t.update_id = u.id AND t.client_id = ?
     WHERE u.id = ?`,
    [client.id, id],
  );
  if (row === null) return "not_found";
  if (!timingSafeEqualHex(hash, row.content_sha256)) return "hash_mismatch";
  if (!(await hashMatches(updateHashMaterial(row.version, row.summary, row.body), row.content_sha256))) return "not_found";
  await db.run(
    `INSERT INTO update_acks (update_id, client_id, content_sha256, status, acked_at) VALUES (?, ?, ?, ?, ?)`,
    [row.id, client.id, row.content_sha256, status, new Date().toISOString()],
  );
  await logCall(db, client.id, "acknowledge_update", row.version);
  return "ok";
}

export async function saveHealthReport(db: Sql, clientId: string, report: HealthReport): Promise<void> {
  await db.run(`INSERT INTO health_reports (client_id, received_at, report_json) VALUES (?, ?, ?)`, [
    clientId,
    new Date().toISOString(),
    JSON.stringify(report),
  ]);
  await logCall(db, clientId, "submit_health_report", null);
}

export async function postItem(
  db: Sql,
  client: ClientRecord,
  item: { type: "spec" | "code" | "request" | "review"; title: string; body: string; hash: string },
): Promise<string> {
  if (!allowsMailbox(client.access)) return "not_found";
  const kind = item.type === "code" ? "code" : "note";
  if (checkLine(kind, item.title) !== null || checkText(kind, item.body) !== null) return "rejected";
  const material = itemHashMaterial(item.type, item.title, item.body);
  if (new TextEncoder().encode(material).byteLength > MAX_TEXT_BYTES) return "rejected";
  const actual = await sha256Hex(material);
  if (!timingSafeEqualHex(item.hash, actual)) return "hash_mismatch";
  const id = crypto.randomUUID();
  await db.run(
    `INSERT INTO mailbox_items (id, author_id, type, title, body, content_sha256, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
    [id, client.id, item.type, item.title, item.body, actual, new Date().toISOString()],
  );
  await logCall(db, client.id, "post_item", null);
  return id;
}

export async function listUnreadItems(db: Sql, clientId: string): Promise<PublicItem[]> {
  const rows = await db.all<ItemRow>(
    `SELECT id, author_id, type, title, body, content_sha256
     FROM mailbox_items
     WHERE author_id != ?
       AND NOT EXISTS (
         SELECT 1 FROM mailbox_acks a WHERE a.item_id = mailbox_items.id AND a.client_id = ?
       )
     ORDER BY created_at ASC
     LIMIT ?`,
    [clientId, clientId, LIST_LIMIT],
  );
  const items: PublicItem[] = [];
  for (const row of rows) {
    const kind = row.type === "code" ? "code" : "note";
    if (checkLine(kind, row.title) !== null || checkText(kind, row.body) !== null) continue;
    if (!(await hashMatches(itemHashMaterial(row.type, row.title, row.body), row.content_sha256))) continue;
    items.push({ id: row.id, from: row.author_id, type: row.type, title: row.title, text: row.body, hash: row.content_sha256 });
  }
  await logCall(db, clientId, "list_items", null);
  return items;
}

export async function acknowledgeItem(
  db: Sql,
  client: ClientRecord,
  id: string,
  hash: string,
  status: "read" | "reviewed" | "declined",
): Promise<"ok" | "not_found" | "hash_mismatch"> {
  if (!allowsMailbox(client.access)) return "not_found";
  const row = await db.first<ItemRow>(
    `SELECT id, author_id, type, title, body, content_sha256 FROM mailbox_items WHERE id = ? AND author_id != ?`,
    [id, client.id],
  );
  if (row === null) return "not_found";
  if (!timingSafeEqualHex(hash, row.content_sha256)) return "hash_mismatch";
  await db.run(
    `INSERT INTO mailbox_acks (item_id, client_id, content_sha256, status, acked_at) VALUES (?, ?, ?, ?, ?)`,
    [row.id, client.id, row.content_sha256, status, new Date().toISOString()],
  );
  await logCall(db, client.id, "acknowledge_item", null);
  return "ok";
}
