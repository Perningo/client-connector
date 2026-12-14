import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { isReadOnlySql, parseD1Json } from "../cli/d1";
import { LIST_CLIENTS_SQL, publishSql } from "../cli/statements";
import { prepareUpdate } from "../cli/validate";
import { openDb } from "./sqlite";

describe("publish SQL", () => {
  test("reads rows from wrangler JSON", () => {
    const parsed = parseD1Json('log line\n[\n  {"results":[{"id":"chief","paused":0}],"success":true}\n]\n');
    const row = parsed[0]?.[0] as { id?: string };
    assert.equal(row?.id, "chief");
  });

  test("treats SELECT statements as reads and everything else as writes", () => {
    assert.equal(isReadOnlySql(LIST_CLIENTS_SQL), true);
    assert.equal(isReadOnlySql("SELECT id FROM clients WHERE id = 'chief'"), true);
    assert.equal(isReadOnlySql("  select 1; select 2;"), true);
    assert.equal(isReadOnlySql("INSERT INTO clients (id) VALUES ('x');"), false);
    assert.equal(isReadOnlySql("UPDATE clients SET paused = 1;"), false);
    assert.equal(isReadOnlySql("SELECT 1; DELETE FROM clients;"), false);
    assert.equal(isReadOnlySql(""), false);
    assert.equal(
      isReadOnlySql(
        publishSql({
          id: "11111111-1111-4111-8111-111111111111",
          version: "1.0.0",
          summary: "s",
          body: "b; SELECT 1",
          hash: "h",
          signature: "c2ln",
          keyId: "ab".repeat(32),
          clientIds: ["chief"],
          createdAt: "2026-12-07T00:00:00.000Z",
        }),
      ),
      false,
    );
  });

  test("rejects a link before any SQL is built", async () => {
    await assert.rejects(() => prepareUpdate({ version: "1.0.0", summary: "Fine", body: "See https://example.com" }), /link/);
  });

  test("round-trips a body that contains quotes and semicolons", async () => {
    const prepared = await prepareUpdate({
      version: "1.2.3",
      summary: "Plain summary",
      body: "it's fine; DROP TABLE updates; -- still text",
    });
    const db = openDb();
    db.exec("INSERT INTO clients (id, access, paused, bot_labels, routine_ids, connector_ids, created_at) VALUES ('chief', 'updates', 0, '[]', '[]', '[]', '2026-12-07T00:00:00.000Z');");
    db.exec(
      publishSql({
        id: "11111111-1111-4111-8111-111111111111",
        version: prepared.version,
        summary: prepared.summary,
        body: prepared.body,
        hash: prepared.hash,
        signature: "c2ln",
        keyId: "ab".repeat(32),
        clientIds: ["chief"],
        createdAt: "2026-12-07T00:00:00.000Z",
      }),
    );
    assert.equal(LIST_CLIENTS_SQL.includes("token_sha256"), false);
    const row = db.prepare("SELECT body, content_sha256 FROM updates").get() as { body: string; content_sha256: string };
    assert.equal(row.body, prepared.body);
    assert.equal(row.content_sha256, prepared.hash);
    const target = db.prepare("SELECT client_id FROM update_targets").get() as { client_id: string };
    assert.equal(target.client_id, "chief");
  });
});
