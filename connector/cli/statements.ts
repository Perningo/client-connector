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

export function publishSql(input: {
  id: string;
  version: string;
  summary: string;
  body: string;
  hash: string;
  clientIds: string[];
  createdAt: string;
}): string {
  const lines = [
    `INSERT INTO updates (id, version, summary, body, content_sha256, created_at) VALUES (${sqlQuote(input.id)}, ${sqlQuote(input.version)}, ${sqlQuote(input.summary)}, ${sqlQuote(input.body)}, ${sqlQuote(input.hash)}, ${sqlQuote(input.createdAt)});`,
    ...input.clientIds.map(
      (clientId) =>
        `INSERT INTO update_targets (update_id, client_id) VALUES (${sqlQuote(input.id)}, ${sqlQuote(clientId)});`,
    ),
  ];
  return lines.join("\n");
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
