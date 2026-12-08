import { sqlJson, sqlQuote } from "./quote";

export function insertClientSql(input: {
  id: string;
  access: string;
  botLabels: string[];
  routineIds: string[];
  connectorIds: string[];
  createdAt: string;
}): string {
  return `INSERT INTO clients (id, access, paused, bot_labels, routine_ids, connector_ids, created_at) VALUES (${sqlQuote(input.id)}, ${sqlQuote(input.access)}, 0, ${sqlJson(input.botLabels)}, ${sqlJson(input.routineIds)}, ${sqlJson(input.connectorIds)}, ${sqlQuote(input.createdAt)});`;
}

export function replaceAllowlistSql(input: {
  id: string;
  botLabels: string[];
  routineIds: string[];
  connectorIds: string[];
}): string {
  return `UPDATE clients SET bot_labels = ${sqlJson(input.botLabels)}, routine_ids = ${sqlJson(input.routineIds)}, connector_ids = ${sqlJson(input.connectorIds)} WHERE id = ${sqlQuote(input.id)};`;
}

export function mintTokenSql(input: { clientId: string; tokenHash: string; at: string }): string {
  return [
    `UPDATE tokens SET revoked_at = ${sqlQuote(input.at)} WHERE client_id = ${sqlQuote(input.clientId)} AND revoked_at IS NULL;`,
    `INSERT INTO tokens (client_id, token_sha256, created_at, revoked_at) VALUES (${sqlQuote(input.clientId)}, ${sqlQuote(input.tokenHash)}, ${sqlQuote(input.at)}, NULL);`,
  ].join("\n");
}

export function setPausedSql(id: string, paused: boolean): string {
  return `UPDATE clients SET paused = ${paused ? 1 : 0} WHERE id = ${sqlQuote(id)};`;
}

export function revokeTokenSql(id: string, at: string): string {
  return `UPDATE tokens SET revoked_at = ${sqlQuote(at)} WHERE client_id = ${sqlQuote(id)} AND revoked_at IS NULL;`;
}

export function activeTokenCountSql(id: string): string {
  return `SELECT COUNT(*) AS n FROM tokens WHERE client_id = ${sqlQuote(id)} AND revoked_at IS NULL;`;
}

export const LIST_CLIENTS_SQL = `SELECT c.id, c.access, c.paused, c.created_at, (SELECT MAX(at) FROM audit_log WHERE client_id = c.id) AS last_used FROM clients c ORDER BY c.id;`;

export function publishSql(input: {
  id: string;
  version: string;
  summary: string;
  body: string;
  hash: string;
  signature: string;
  keyId: string;
  clientIds: string[];
  createdAt: string;
}): string {
  return [
    `INSERT INTO updates (id, version, summary, body, content_sha256, signature, key_id, created_at) VALUES (${sqlQuote(input.id)}, ${sqlQuote(input.version)}, ${sqlQuote(input.summary)}, ${sqlQuote(input.body)}, ${sqlQuote(input.hash)}, ${sqlQuote(input.signature)}, ${sqlQuote(input.keyId)}, ${sqlQuote(input.createdAt)});`,
    ...input.clientIds.map(
      (clientId) => `INSERT INTO update_targets (update_id, client_id) VALUES (${sqlQuote(input.id)}, ${sqlQuote(clientId)});`,
    ),
  ].join("\n");
}

export function selectKeySql(keyId: string): string {
  return `SELECT key_id FROM signing_keys WHERE key_id = ${sqlQuote(keyId)};`;
}

export function registerKeySql(input: { keyId: string; publicKey: string; createdAt: string }): string {
  return `INSERT INTO signing_keys (key_id, public_key, created_at) VALUES (${sqlQuote(input.keyId)}, ${sqlQuote(input.publicKey)}, ${sqlQuote(input.createdAt)}) ON CONFLICT(key_id) DO UPDATE SET public_key = excluded.public_key;`;
}

export const ACKS_SQL = `SELECT client_id, update_id, status, content_sha256, acked_at FROM update_acks ORDER BY acked_at DESC LIMIT 50;`;

export const HEALTH_SQL = `SELECT h.client_id, h.received_at, h.report_json
FROM health_reports h
JOIN (
  SELECT client_id, MAX(id) AS id FROM health_reports GROUP BY client_id
) latest ON latest.id = h.id
ORDER BY h.client_id;`;

export function selectClientsSql(ids: string[]): string {
  const list = ids.map((id) => sqlQuote(id)).join(", ");
  return `SELECT id, access, paused FROM clients WHERE id IN (${list});`;
}

export function selectClientSql(id: string): string {
  return `SELECT id, access, paused FROM clients WHERE id = ${sqlQuote(id)};`;
}
