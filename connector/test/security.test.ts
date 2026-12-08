import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { mkdtemp, rm, stat } from "node:fs/promises";
import { DatabaseSync } from "node:sqlite";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, test } from "node:test";
import { formatClientLine, generateKeypair } from "../cli/keys";
import { LIST_CLIENTS_SQL } from "../cli/statements";
import worker from "../src/index";
import { pinSigningKey } from "../src/db";
import { allowBucket, windowStart, CLIENT_MAX } from "../src/limit";
import { verifySignature, updateSignMaterial } from "../src/sign";
import { sqlFromD1 } from "../src/types";
import { asD1, openDb } from "./sqlite";
import { makeSigner } from "./signer";

describe("lockdown", () => {
  test("only POST /mcp is served and security headers are set", async () => {
    const db = openDb();
    const paths = ["/", "/publish", "/.well-known/oauth-protected-resource", "/.well-known/openid-configuration"];
    for (const path of paths) {
      const response = await worker.fetch(new Request(`https://connector.example${path}`), { DB: asD1(db) });
      assert.equal(response.status, 404);
      assert.equal(response.headers.get("access-control-allow-origin"), null);
      assert.equal(response.headers.get("x-frame-options"), "DENY");
      assert.equal(response.headers.get("x-content-type-options"), "nosniff");
    }
    const getMcp = await worker.fetch(new Request("https://connector.example/mcp"), { DB: asD1(db) });
    assert.equal(getMcp.status, 404);
  });

  test("a full client rate bucket returns a generic 429", async () => {
    const db = openDb();
    const start = windowStart();
    db.prepare(`INSERT INTO rate_counters (bucket, window_start, count) VALUES (?, ?, ?)`).run("client:chief", start, CLIENT_MAX);
    db.prepare(
      `INSERT INTO clients (id, access, paused, bot_labels, routine_ids, connector_ids, created_at) VALUES ('chief', 'both', 0, '["chief"]', '["weekly_update"]', '["gmail"]', '2026-12-08T00:00:00.000Z')`,
    ).run();
    const token = "chief-token-chief-token-chief-token-1234";
    const { sha256Hex } = await import("../src/auth");
    db.prepare(`INSERT INTO tokens (client_id, token_sha256, created_at, revoked_at) VALUES (?, ?, ?, NULL)`).run(
      "chief",
      await sha256Hex(token),
      "2026-12-08T00:00:00.000Z",
    );
    const response = await worker.fetch(
      new Request("https://connector.example/mcp", {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      }),
      { DB: asD1(db) },
    );
    assert.equal(response.status, 429);
    assert.equal(await response.text(), "Too many requests");
    assert.equal(response.headers.get("access-control-allow-origin"), null);
  });

  test("the rate limiter resets when the window changes", async () => {
    const db = openDb();
    const sql = sqlFromD1(asD1(db));
    assert.equal(await allowBucket(sql, "ip:unknown", 1, 0), true);
    assert.equal(await allowBucket(sql, "ip:unknown", 1, 1), false);
    assert.equal(await allowBucket(sql, "ip:unknown", 1, 60_000), false);
    assert.equal(await allowBucket(sql, "ip:unknown", 1, 120_000), true);
  });

  test("an unsigned update is not returned and a bad signature is not stored", async () => {
    const db = openDb();
    const signer = await makeSigner();
    db.prepare(`INSERT INTO signing_keys (key_id, public_key, created_at) VALUES (?, ?, ?)`).run(
      signer.keyId,
      signer.publicKey,
      "2026-12-08T00:00:00.000Z",
    );
    db.prepare(
      `INSERT INTO clients (id, access, paused, bot_labels, routine_ids, connector_ids, created_at) VALUES ('chief', 'updates', 0, '["chief"]', '[]', '[]', '2026-12-08T00:00:00.000Z')`,
    ).run();
    const { storeSignedUpdate, listApprovedUpdates, pinSigningKey: pin } = await import("../src/db");
    const sql = sqlFromD1(asD1(db));
    pin(sql, signer.keyId, signer.publicKey);
    const { sha256Hex } = await import("../src/auth");
    const version = "1.0.0";
    const summary = "Plain summary";
    const body = "Readable text for the approver.";
    const hash = await sha256Hex(`${version}\n${summary}\n${body}`);
    const bad = await storeSignedUpdate(sql, {
      version,
      summary,
      body,
      hash,
      clientIds: ["chief"],
      signature: "aa".repeat(32),
      keyId: signer.keyId,
    });
    assert.equal(bad.ok, false);
    const signature = await signer.sign(version, summary, body, ["chief"]);
    const good = await storeSignedUpdate(sql, {
      version,
      summary,
      body,
      hash,
      clientIds: ["chief"],
      signature,
      keyId: signer.keyId,
    });
    assert.equal(good.ok, true);
    db.prepare(
      `INSERT INTO updates (id, version, summary, body, content_sha256, signature, key_id, created_at) VALUES ('33333333-3333-4333-8333-333333333333', '2.0.0', 'Unsigned', 'Hidden text', ?, '', '', '2026-12-08T00:00:00.000Z')`,
    ).run(hash);
    db.prepare(`INSERT INTO update_targets (update_id, client_id) VALUES ('33333333-3333-4333-8333-333333333333', 'chief')`).run();
    const updates = await listApprovedUpdates(sql, "chief");
    assert.equal(updates.length, 1);
    assert.equal(updates[0]?.version, "1.0.0");
    assert.equal(updates[0]?.keyId, signer.keyId);
    assert.equal(await verifySignature(signer.publicKey, signature, updateSignMaterial(version, summary, body, ["chief"])), true);
  });

  test("mailbox items addressed to one client are hidden from the others", async () => {
    const db = openDb();
    db.exec(`
      INSERT INTO clients (id, access, paused, bot_labels, routine_ids, connector_ids, created_at) VALUES
        ('chief', 'both', 0, '[]', '[]', '[]', '2026-12-08T00:00:00.000Z'),
        ('claude', 'mailbox', 0, '[]', '[]', '[]', '2026-12-08T00:00:00.000Z'),
        ('other', 'mailbox', 0, '[]', '[]', '[]', '2026-12-08T00:00:00.000Z');
    `);
    const { postItem, listUnreadItems, acknowledgeItem } = await import("../src/db");
    const { sha256Hex } = await import("../src/auth");
    const { itemHashMaterial } = await import("../src/text");
    const sql = sqlFromD1(asD1(db));
    const chief = { id: "chief", access: "both" as const, paused: false, botLabels: [], routineIds: [], connectorIds: [] };
    const claude = { id: "claude", access: "mailbox" as const, paused: false, botLabels: [], routineIds: [], connectorIds: [] };
    const other = { id: "other", access: "mailbox" as const, paused: false, botLabels: [], routineIds: [], connectorIds: [] };
    const title = "Note";
    const text = "Data only. <script>no</script>";
    const hash = await sha256Hex(itemHashMaterial("request", "chief", title, text));
    const id = await postItem(sql, claude, { type: "request", to: "chief", title, body: text, hash });
    assert.match(id, /^[0-9a-f-]{36}$/);
    const forChief = await listUnreadItems(sql, "chief");
    const forClaude = await listUnreadItems(sql, "claude");
    const forOther = await listUnreadItems(sql, "other");
    assert.equal(forChief.length, 1);
    assert.equal(forChief[0]?.text, text);
    assert.deepEqual(forClaude, []);
    assert.deepEqual(forOther, []);
    assert.equal(await acknowledgeItem(sql, other, id, hash, "read"), "rejected");
    assert.equal(await acknowledgeItem(sql, claude, id, hash, "read"), "rejected");
    assert.equal(await acknowledgeItem(sql, chief, id, hash, "read"), "ok");
    assert.equal((await listUnreadItems(sql, "chief")).length, 0);
  });

  test("legacy mailbox rows are assigned to chief", () => {
    const db = new DatabaseSync(":memory:");
    db.exec(readFileSync(new URL("../migrations/0001_init.sql", import.meta.url), "utf8"));
    db.exec(
      `INSERT INTO mailbox_items (id, author_id, type, title, body, content_sha256, created_at) VALUES ('old', 'claude', 'request', 'Old', 'text', '${"ab".repeat(32)}', '2026-12-07T00:00:00.000Z')`,
    );
    db.exec(readFileSync(new URL("../migrations/0002_recipient_and_signatures.sql", import.meta.url), "utf8"));
    const row = db.prepare("SELECT recipient_id FROM mailbox_items WHERE id = 'old'").get() as { recipient_id: string };
    assert.equal(row.recipient_id, "chief");
  });
});

describe("operator commands", () => {
  test("list-clients output has no token material", () => {
    assert.equal(LIST_CLIENTS_SQL.includes("token"), false);
    const line = formatClientLine({
      id: "chief",
      access: "both",
      paused: 0,
      created_at: "2026-12-08T00:00:00.000Z",
      last_used: "2026-12-08T01:00:00.000Z",
    });
    assert.equal(line, "chief both active created 2026-12-08T00:00:00.000Z last-used 2026-12-08T01:00:00.000Z");
    assert.equal(line.includes("hash"), false);
  });

  test("keygen writes mode 600 files and does not return the private key", async () => {
    const dir = await mkdtemp(join(tmpdir(), "client-connector-keys-"));
    try {
      const created = await generateKeypair(dir);
      assert.equal(created.created, true);
      assert.match(created.keyId, /^[0-9a-f]{64}$/);
      for (const name of ["private.key", "public.key", "key.id"]) {
        const info = await stat(join(dir, name));
        assert.equal(info.mode & 0o077, 0);
      }
      const again = await generateKeypair(dir);
      assert.equal(again.created, false);
      assert.equal(again.keyId, created.keyId);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});
