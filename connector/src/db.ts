import { sha256Hex, timingSafeEqualHex } from "./auth";
import type { HealthReport } from "./health";
import { updateSignMaterial, verifySignature } from "./sign";
import {
  CLIENT_ID_PATTERN,
  UUID_PATTERN,
  VERSION_PATTERN,
  checkLine,
  checkText,
  itemHashMaterial,
  updateHashMaterial,
} from "./text";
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
  signature: string;
  key_id: string;
  public_key: string;
}

interface ItemRow {
  id: string;
  author_id: string;
  type: string;
  title: string;
  body: string;
  content_sha256: string;
  recipient_id: string;
}

export interface PublicUpdate {
  id: string;
  version: string;
  summary: string;
  text: string;
  hash: string;
  signature: string;
  keyId: string;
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
const OPERATOR_ID = "chief";
const PER_SENDER_CAP = 5;

export interface PinnedKey {
  keyId: string;
  publicKey: string;
}

const pinnedKeys = new WeakMap<Sql, PinnedKey>();

export function pinSigningKey(db: Sql, keyId: string, publicKey: string): void {
  pinnedKeys.set(db, { keyId, publicKey });
}

function pinnedFor(db: Sql): PinnedKey | null {
  return pinnedKeys.get(db) ?? null;
}

function sameText(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function versionValue(version: string): number {
  const parts = version.split(".");
  if (parts.length !== 3) return -1;
  const numbers = parts.map((part) => Number(part));
  if (numbers.some((n) => !Number.isInteger(n))) return -1;
  return numbers[0]! * 1_000_000 + numbers[1]! * 1_000 + numbers[2]!;
}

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

const DUMMY_HASH = "0".repeat(64);

export async function findClientByTokenHash(db: Sql, tokenHash: string): Promise<ClientRecord | "invalid" | null> {
  const row = await db.first<ClientRow & { token_sha256: string }>(
    `SELECT t.token_sha256, c.id, c.access, c.paused, c.bot_labels, c.routine_ids, c.connector_ids
     FROM tokens t
     JOIN clients c ON c.id = t.client_id
     WHERE t.token_sha256 = ? AND t.revoked_at IS NULL`,
    [tokenHash],
  );
  const matches = timingSafeEqualHex(tokenHash, row?.token_sha256 ?? DUMMY_HASH);
  if (!matches || row === undefined || row === null) return null;
  return clientFromRow(row) ?? "invalid";
}

async function hashMatches(material: string, stored: string): Promise<boolean> {
  if (new TextEncoder().encode(material).byteLength > MAX_TEXT_BYTES) return false;
  return timingSafeEqualHex(await sha256Hex(material), stored);
}

export async function listApprovedUpdates(db: Sql, clientId: string): Promise<PublicUpdate[]> {
  const rows = await db.all<UpdateRow>(
    `SELECT u.id, u.version, u.summary, u.body, u.content_sha256, u.signature, u.key_id, k.public_key
     FROM updates u
     JOIN update_targets t ON t.update_id = u.id AND t.client_id = ?
     JOIN signing_keys k ON k.key_id = u.key_id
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
  const pin = pinnedFor(db);
  const applied = await db.all<{ version: string; content_sha256: string }>(
    `SELECT u.version, u.content_sha256 FROM update_acks a
     JOIN updates u ON u.id = a.update_id
     WHERE a.client_id = ? AND a.status = 'applied'`,
    [clientId],
  );
  let highest = -1;
  const appliedHashes = new Set<string>();
  for (const item of applied) {
    highest = Math.max(highest, versionValue(item.version));
    appliedHashes.add(item.content_sha256);
  }
  const updates: PublicUpdate[] = [];
  for (const row of rows) {
    if (!pin || !sameText(row.key_id, pin.keyId) || !sameText(row.public_key, pin.publicKey)) continue;
    if (versionValue(row.version) <= highest || appliedHashes.has(row.content_sha256)) continue;
    if (checkLine("update", row.summary) !== null || checkText("update", row.body) !== null) continue;
    if (!(await hashMatches(updateHashMaterial(row.version, row.summary, row.body), row.content_sha256))) continue;
    const targets = await db.all<{ client_id: string }>(
      `SELECT client_id FROM update_targets WHERE update_id = ? ORDER BY client_id`,
      [row.id],
    );
    const clientIds = targets.map((target) => target.client_id);
    const signed = await verifySignature(
      pin.publicKey,
      row.signature,
      updateSignMaterial(row.version, row.summary, row.body, clientIds, row.id),
    );
    if (!signed) continue;
    updates.push({
      id: row.id,
      version: row.version,
      summary: row.summary,
      text: row.body,
      hash: row.content_sha256,
      signature: row.signature,
      keyId: pin.keyId,
    });
  }
  return updates;
}

export interface SignedUpdateInput {
  id: string;
  version: string;
  summary: string;
  body: string;
  hash: string;
  clientIds: string[];
  signature: string;
  keyId: string;
}

export async function storeSignedUpdate(
  db: Sql,
  input: SignedUpdateInput,
): Promise<{ ok: true; id: string } | { ok: false; error: "rejected" | "unknown_key" | "bad_signature" | "not_found" }> {
  if (!UUID_PATTERN.test(input.id) || !VERSION_PATTERN.test(input.version)) return { ok: false, error: "rejected" };
  if (input.clientIds.length === 0 || input.clientIds.length > 20) return { ok: false, error: "rejected" };
  if (new Set(input.clientIds).size !== input.clientIds.length) return { ok: false, error: "rejected" };
  if (input.clientIds.some((id) => !CLIENT_ID_PATTERN.test(id))) return { ok: false, error: "rejected" };
  if (checkLine("update", input.summary) !== null || checkText("update", input.body) !== null) return { ok: false, error: "rejected" };
  const material = updateHashMaterial(input.version, input.summary, input.body);
  if (new TextEncoder().encode(material).byteLength > MAX_TEXT_BYTES) return { ok: false, error: "rejected" };
  const actualHash = await sha256Hex(material);
  if (!timingSafeEqualHex(input.hash, actualHash)) return { ok: false, error: "rejected" };
  const pin = pinnedFor(db);
  const key = await db.first<{ public_key: string }>(`SELECT public_key FROM signing_keys WHERE key_id = ?`, [input.keyId]);
  if (key === null) return { ok: false, error: "unknown_key" };
  const trustKey = pin && sameText(pin.keyId, input.keyId) ? pin.publicKey : key.public_key;
  const signed = await verifySignature(
    trustKey,
    input.signature,
    updateSignMaterial(input.version, input.summary, input.body, input.clientIds, input.id),
  );
  if (!signed) return { ok: false, error: "bad_signature" };
  for (const clientId of input.clientIds) {
    const client = await db.first<{ access: string; paused: number }>(`SELECT access, paused FROM clients WHERE id = ?`, [clientId]);
    if (client === null || !allowsUpdates(client.access as ClientRecord["access"]) || client.paused !== 0) {
      return { ok: false, error: "not_found" };
    }
  }
  const createdAt = new Date().toISOString();
  await db.run(
    `INSERT INTO updates (id, version, summary, body, content_sha256, signature, key_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    [input.id, input.version, input.summary, input.body, actualHash, input.signature, input.keyId, createdAt],
  );
  for (const clientId of input.clientIds) {
    await db.run(`INSERT INTO update_targets (update_id, client_id) VALUES (?, ?)`, [input.id, clientId]);
  }
  return { ok: true, id: input.id };
}

export async function acknowledgeUpdate(
  db: Sql,
  client: ClientRecord,
  id: string,
  hash: string,
  status: "applied" | "declined" | "failed",
): Promise<"ok" | "rejected"> {
  if (!allowsUpdates(client.access)) return "rejected";
  const row = await db.first<UpdateRow>(
    `SELECT u.id, u.version, u.summary, u.body, u.content_sha256, u.signature, u.key_id, k.public_key
     FROM updates u
     JOIN update_targets t ON t.update_id = u.id AND t.client_id = ?
     JOIN signing_keys k ON k.key_id = u.key_id
     WHERE u.id = ?`,
    [client.id, id],
  );
  if (row === null) return "rejected";
  if (!timingSafeEqualHex(hash, row.content_sha256)) return "rejected";
  if (!(await hashMatches(updateHashMaterial(row.version, row.summary, row.body), row.content_sha256))) return "rejected";
  const targets = await db.all<{ client_id: string }>(`SELECT client_id FROM update_targets WHERE update_id = ?`, [row.id]);
  const pin = pinnedFor(db);
  if (!pin || !sameText(row.key_id, pin.keyId) || !sameText(row.public_key, pin.publicKey)) return "rejected";
  const signedOk = await verifySignature(
    pin.publicKey,
    row.signature,
    updateSignMaterial(row.version, row.summary, row.body, targets.map((target) => target.client_id), row.id),
  );
  if (!signedOk) return "rejected";
  const prior = await db.first<{ n: number }>(
    `SELECT COUNT(*) AS n FROM update_acks WHERE update_id = ? AND client_id = ? AND status = ?`,
    [row.id, client.id, status],
  );
  if ((prior?.n ?? 0) > 0) return "ok";
  const failed = await db.first<{ n: number }>(
    `SELECT COUNT(*) AS n FROM update_acks WHERE update_id = ? AND client_id = ? AND status = 'failed'`,
    [row.id, client.id],
  );
  if (status === "failed" && (failed?.n ?? 0) >= 5) return "rejected";
  await db.run(
    `INSERT INTO update_acks (update_id, client_id, content_sha256, status, acked_at) VALUES (?, ?, ?, ?, ?)`,
    [row.id, client.id, row.content_sha256, status, new Date().toISOString()],
  );
  return "ok";
}

export async function saveHealthReport(db: Sql, clientId: string, report: HealthReport): Promise<void> {
  await db.run(`INSERT INTO health_reports (client_id, received_at, report_json) VALUES (?, ?, ?)`, [
    clientId,
    new Date().toISOString(),
    JSON.stringify(report),
  ]);
}

export async function postItem(
  db: Sql,
  client: ClientRecord,
  item: { type: "spec" | "code" | "request" | "review"; to: string; title: string; body: string; hash: string },
): Promise<string> {
  if (!allowsMailbox(client.access)) return "rejected";
  if (!CLIENT_ID_PATTERN.test(item.to)) return "rejected";
  if (client.id !== OPERATOR_ID && item.to !== OPERATOR_ID) return "rejected";
  const recipient = await db.first<{ access: string; paused: number }>(`SELECT access, paused FROM clients WHERE id = ?`, [item.to]);
  if (recipient === null || recipient.paused !== 0 || !allowsMailbox(recipient.access as ClientRecord["access"])) return "rejected";
  const kind = item.type === "code" ? "code" : "note";
  if (checkLine(kind, item.title) !== null || checkText(kind, item.body) !== null) return "rejected";
  const material = itemHashMaterial(item.type, item.to, item.title, item.body);
  if (new TextEncoder().encode(material).byteLength > MAX_TEXT_BYTES) return "rejected";
  const actual = await sha256Hex(material);
  if (!timingSafeEqualHex(item.hash, actual)) return "rejected";
  const id = crypto.randomUUID();
  const stored = await db.all<{ id: string }>(
    `INSERT INTO mailbox_items (id, author_id, recipient_id, type, title, body, content_sha256, created_at)
     SELECT ?, ?, ?, ?, ?, ?, ?, ?
     WHERE (
       SELECT COUNT(*) FROM mailbox_items m
       WHERE m.author_id = ? AND m.recipient_id = ?
         AND NOT EXISTS (SELECT 1 FROM mailbox_acks a WHERE a.item_id = m.id AND a.client_id = m.recipient_id)
     ) < ?
     RETURNING id`,
    [id, client.id, item.to, item.type, item.title, item.body, actual, new Date().toISOString(), client.id, item.to, PER_SENDER_CAP],
  );
  return stored[0]?.id ?? "rejected";
}

export async function listUnreadItems(db: Sql, clientId: string): Promise<PublicItem[]> {
  const rows = await db.all<ItemRow>(
    `SELECT id, author_id, recipient_id, type, title, body, content_sha256
     FROM mailbox_items
     WHERE recipient_id = ?
       AND NOT EXISTS (
         SELECT 1 FROM mailbox_acks a WHERE a.item_id = mailbox_items.id AND a.client_id = ?
       )
     ORDER BY CASE WHEN author_id = 'chief' THEN 0 ELSE 1 END, created_at DESC
     LIMIT 200`,
    [clientId, clientId],
  );
  const perSender = new Map<string, number>();
  const items: PublicItem[] = [];
  for (const row of rows) {
    const kind = row.type === "code" ? "code" : "note";
    if (checkLine(kind, row.title) !== null || checkText(kind, row.body) !== null) continue;
    if (!(await hashMatches(itemHashMaterial(row.type, row.recipient_id, row.title, row.body), row.content_sha256))) continue;
    const seen = perSender.get(row.author_id) ?? 0;
    if (seen >= PER_SENDER_CAP) continue;
    perSender.set(row.author_id, seen + 1);
    items.push({ id: row.id, from: row.author_id, type: row.type, title: row.title, text: row.body, hash: row.content_sha256 });
    if (items.length >= LIST_LIMIT) break;
  }
  return items;
}

export async function acknowledgeItem(
  db: Sql,
  client: ClientRecord,
  id: string,
  hash: string,
  status: "read" | "reviewed" | "declined",
): Promise<"ok" | "rejected"> {
  if (!allowsMailbox(client.access)) return "rejected";
  const row = await db.first<ItemRow>(
    `SELECT id, author_id, recipient_id, type, title, body, content_sha256 FROM mailbox_items WHERE id = ? AND recipient_id = ?`,
    [id, client.id],
  );
  if (row === null) return "rejected";
  if (!timingSafeEqualHex(hash, row.content_sha256)) return "rejected";
  const prior = await db.first<{ status: string }>(
    `SELECT status FROM mailbox_acks WHERE item_id = ? AND client_id = ?`,
    [row.id, client.id],
  );
  if (prior) return prior.status === status ? "ok" : "rejected";
  await db.run(
    `INSERT INTO mailbox_acks (item_id, client_id, content_sha256, status, acked_at) VALUES (?, ?, ?, ?, ?)`,
    [row.id, client.id, row.content_sha256, status, new Date().toISOString()],
  );
  return "ok";
}
