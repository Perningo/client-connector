import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { mkdtemp, readFile, rm, stat, symlink, writeFile } from "node:fs/promises";
import { DatabaseSync } from "node:sqlite";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, test } from "node:test";
import { formatClientLine, generateKeypair, writeTokenFile } from "../cli/keys";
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
      id: "55555555-5555-4555-8555-555555555555",
      version,
      summary,
      body,
      hash,
      clientIds: ["chief"],
      signature: "aa".repeat(32),
      keyId: signer.keyId,
    });
    assert.equal(bad.ok, false);
    const updateId = "44444444-4444-4444-8444-444444444444";
    const signature = await signer.sign(version, summary, body, ["chief"], updateId);
    const good = await storeSignedUpdate(sql, {
      id: updateId,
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
    assert.equal(await verifySignature(signer.publicKey, signature, updateSignMaterial(version, summary, body, ["chief"], updateId)), true);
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
    const text = "Data only. Keep this note.";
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
    const previous = process.env.CLIENT_CONNECTOR_OPERATOR_KEY_FILE;
    process.env.CLIENT_CONNECTOR_OPERATOR_KEY_FILE = join(dir, "operator.key");
    try {
      await assert.rejects(() => generateKeypair(join(dir, "keys")), /login/);
      const { randomBytes } = await import("node:crypto");
      await writeFile(join(dir, "operator.key"), randomBytes(32), { mode: 0o600 });
      const created = await generateKeypair(join(dir, "keys"));
      assert.equal(created.created, true);
      assert.match(created.keyId, /^[0-9a-f]{64}$/);
      for (const name of ["private.key", "public.key", "key.id"]) {
        const info = await stat(join(dir, "keys", name));
        assert.equal(info.mode & 0o077, 0);
      }
      const stored = await readFile(join(dir, "keys", "private.key"), "utf8");
      assert.match(stored, /^enc1:/);
      const again = await generateKeypair(join(dir, "keys"));
      assert.equal(again.created, false);
      assert.equal(again.keyId, created.keyId);
    } finally {
      if (previous === undefined) delete process.env.CLIENT_CONNECTOR_OPERATOR_KEY_FILE;
      else process.env.CLIENT_CONNECTOR_OPERATOR_KEY_FILE = previous;
      await rm(dir, { recursive: true, force: true });
    }
  });

  test("every command names local or remote, and remote mode needs Cloudflare variables", async () => {
    const { spawn } = await import("node:child_process");
    const tsx = join(process.cwd(), "node_modules/tsx/dist/cli.mjs");
    const env = { ...process.env };
    delete env.CLOUDFLARE_API_TOKEN;
    delete env.CLOUDFLARE_ACCOUNT_ID;
    const run = (args: string[]) =>
      new Promise<{ code: number | null; stdout: string; stderr: string }>((resolve) => {
        const child = spawn(process.execPath, [tsx, "cli/main.ts", ...args], { cwd: process.cwd(), env });
        let stdout = "";
        let stderr = "";
        child.stdout.setEncoding("utf8");
        child.stderr.setEncoding("utf8");
        child.stdout.on("data", (chunk) => {
          stdout += chunk;
        });
        child.stderr.on("data", (chunk) => {
          stderr += chunk;
        });
        child.on("exit", (code) => resolve({ code, stdout, stderr }));
      });
    const help = await run(["help"]);
    assert.equal(help.code, 0);
    assert.match(help.stdout, /^\[local\]\n/);
    const remote = await run(["revoke-token", "--id", "bob", "--remote"]);
    assert.equal(remote.code, 1);
    assert.match(remote.stdout, /^\[REMOTE\]\n/);
    assert.match(remote.stderr, /CLOUDFLARE_API_TOKEN/);
    assert.equal(remote.stderr.includes("wrangler"), false);
  });

  test("mint-token files are created mode 600 and refuse existing paths", async () => {
    const dir = await mkdtemp(join(tmpdir(), "client-connector-token-"));
    try {
      const precious = join(dir, "precious");
      await writeFile(precious, "keep\n", { mode: 0o644 });
      const link = join(dir, "out.env");
      await symlink(precious, link);
      await assert.rejects(() => writeTokenFile(link, "TOKEN=fake\n"), /exists/);
      assert.equal(await readFile(precious, "utf8"), "keep\n");
      const existing = join(dir, "existing.env");
      await writeFile(existing, "old\n", { mode: 0o644 });
      await assert.rejects(() => writeTokenFile(existing, "TOKEN=fake\n"), /exists/);
      assert.equal(await readFile(existing, "utf8"), "old\n");
      assert.equal((await stat(existing)).mode & 0o777, 0o644);
      const fresh = join(dir, "new.env");
      await writeTokenFile(fresh, "TOKEN=fake\n");
      assert.equal((await stat(fresh)).mode & 0o077, 0);
      assert.equal(await readFile(fresh, "utf8"), "TOKEN=fake\n");
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});
