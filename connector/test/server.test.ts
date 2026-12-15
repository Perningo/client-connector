import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { describe, test } from "node:test";
import { sha256Hex } from "../src/auth";
import worker from "../src/index";
import { itemHashMaterial, updateHashMaterial } from "../src/text";
import { makeSigner } from "./signer";
import { asD1, openDb } from "./sqlite";

const signingPins = new Map<ReturnType<typeof openDb>, { keyId: string; publicKey: string }>();

const CHIEF_TOKEN = "chief-token-chief-token-chief-token-1234";
const CLAUDE_TOKEN = "claude-token-claude-token-claude-token-12";

function hashMaterial(material: string): string {
  return createHash("sha256").update(material).digest("hex");
}

async function seed() {
  const db = openDb();
  const chiefHash = await sha256Hex(CHIEF_TOKEN);
  const claudeHash = await sha256Hex(CLAUDE_TOKEN);
  db.exec(`
    INSERT INTO clients (id, access, paused, bot_labels, routine_ids, connector_ids, created_at) VALUES
      ('chief', 'both', 0, '["chief"]', '["weekly_update"]', '["gmail"]', '2026-12-07T00:00:00.000Z'),
      ('claude', 'mailbox', 0, '[]', '[]', '[]', '2026-12-07T00:00:00.000Z');
    INSERT INTO tokens (client_id, token_sha256, created_at, revoked_at) VALUES
      ('chief', '${chiefHash}', '2026-12-07T00:00:00.000Z', NULL),
      ('claude', '${claudeHash}', '2026-12-07T00:00:00.000Z', NULL);
  `);
  const signer = await makeSigner();
  db.prepare(`INSERT INTO signing_keys (key_id, public_key, created_at) VALUES (?, ?, ?)`).run(
    signer.keyId,
    signer.publicKey,
    "2026-12-07T00:00:00.000Z",
  );
  const summary = "Plain summary";
  const body = "The approver reads this text and decides.";
  const material = updateHashMaterial("1.0.0", summary, body);
  const contentHash = hashMaterial(material);
  const updateId = "11111111-1111-4111-8111-111111111111";
  const signature = await signer.sign("1.0.0", summary, body, ["chief"], updateId);
  db.prepare(
    `INSERT INTO updates (id, version, summary, body, content_sha256, signature, key_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    "11111111-1111-4111-8111-111111111111",
    "1.0.0",
    summary,
    body,
    contentHash,
    signature,
    signer.keyId,
    "2026-12-07T00:00:00.000Z",
  );
  db.prepare(`INSERT INTO update_targets (update_id, client_id) VALUES (?, ?)`).run(
    "11111111-1111-4111-8111-111111111111",
    "chief",
  );
  db.prepare(
    `INSERT INTO updates (id, version, summary, body, content_sha256, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
  ).run(
    "22222222-2222-4222-8222-222222222222",
    "9.9.9",
    "See https://example.com",
    "hidden",
    hashMaterial(updateHashMaterial("9.9.9", "See https://example.com", "hidden")),
    "2026-12-07T00:00:01.000Z",
  );
  db.prepare(`INSERT INTO update_targets (update_id, client_id) VALUES (?, ?)`).run(
    "22222222-2222-4222-8222-222222222222",
    "chief",
  );
  signingPins.set(db, { keyId: signer.keyId, publicKey: signer.publicKey });
  return { db, contentHash, signer };
}

function parseMcp(text: string): { result?: Record<string, unknown>; error?: { message?: string } } {
  const trimmed = text.trim();
  const payload = trimmed.startsWith("{")
    ? trimmed
    : trimmed
        .split("\n")
        .filter((line) => line.startsWith("data:"))
        .map((line) => line.slice(5).trim())
        .at(-1);
  if (!payload) throw new Error(`No MCP payload: ${trimmed.slice(0, 300)}`);
  return JSON.parse(payload) as { result?: Record<string, unknown>; error?: { message?: string } };
}

async function post(
  db: ReturnType<typeof openDb>,
  token: string | null,
  message: unknown,
  path = "/mcp",
) {
  const headers = new Headers({
    "content-type": "application/json",
    accept: "application/json, text/event-stream",
  });
  if (token !== null) headers.set("authorization", `Bearer ${token}`);
  const response = await worker.fetch(
    new Request(`https://connector.example${path}`, {
      method: "POST",
      headers,
      body: JSON.stringify(message),
    }),
    {
      DB: asD1(db),
      SIGNING_KEY_ID: signingPins.get(db)?.keyId,
      SIGNING_PUBLIC_KEY: signingPins.get(db)?.publicKey,
    },
  );
  return { status: response.status, text: await response.text(), www: response.headers.get("www-authenticate") };
}

function toolJson(text: string): Record<string, unknown> {
  const body = parseMcp(text);
  const content = body.result?.content as Array<{ text?: string }> | undefined;
  const raw = content?.[0]?.text;
  if (typeof raw !== "string") throw new Error(`No tool text: ${text.slice(0, 400)}`);
  return JSON.parse(raw) as Record<string, unknown>;
}

describe("connector worker", () => {
  test("rejects a missing or wrong token with 401 and does not write a call log", async () => {
    const { db } = await seed();
    const missing = await post(db, null, { jsonrpc: "2.0", id: 1, method: "tools/list" });
    assert.equal(missing.status, 401);
    assert.match(missing.www ?? "", /Bearer/);
    const wrong = await post(db, `${CHIEF_TOKEN}x`, { jsonrpc: "2.0", id: 1, method: "tools/list" });
    assert.equal(wrong.status, 401);
    const logged = db.prepare("SELECT client_id, tool, result FROM audit_log").all();
    const dumped = JSON.stringify(logged);
    assert.equal(dumped.includes(CHIEF_TOKEN), false);
    assert.equal(dumped.includes("token_sha256"), false);
    assert.equal(logged.length, 1);
    const row = logged[0] as { client_id: string; tool: string; result: string };
    assert.equal(row.client_id, "-");
    assert.equal(row.tool, "auth");
    assert.equal(row.result, "denied");
  });

  test("serves update tools to the client token and hides unsafe rows", async () => {
    const { db, contentHash, signer } = await seed();
    const listed = await post(db, CHIEF_TOKEN, { jsonrpc: "2.0", id: 1, method: "initialize", params: {
      protocolVersion: "2025-11-25",
      capabilities: {},
      clientInfo: { name: "test", version: "0" },
    } });
    assert.equal(listed.status, 200);
    const tools = await post(db, CHIEF_TOKEN, { jsonrpc: "2.0", id: 2, method: "tools/list" });
    const names = ((parseMcp(tools.text).result?.tools ?? []) as Array<{ name: string }>).map((tool) => tool.name).sort();
    assert.deepEqual(names, [
      "acknowledge_item",
      "acknowledge_update",
      "get_approved_updates",
      "list_items",
      "post_item",
      "submit_health_report",
    ]);

    const updates = toolJson((await post(db, CHIEF_TOKEN, {
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "get_approved_updates", arguments: {} },
    })).text);
    const rows = updates.updates as Array<{ id: string; hash: string; text: string }>;
    assert.equal(rows.length, 1);
    assert.equal(rows[0]?.id, "11111111-1111-4111-8111-111111111111");
    assert.equal(rows[0]?.hash, contentHash);
    assert.equal((rows[0] as { keyId?: string }).keyId, signer.keyId);
    assert.equal(typeof (rows[0] as { signature?: string }).signature, "string");
    assert.equal(JSON.stringify(updates).includes("https://"), false);

    const failed = toolJson((await post(db, CHIEF_TOKEN, {
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: {
        name: "acknowledge_update",
        arguments: { id: rows[0]?.id, hash: contentHash, status: "failed" },
      },
    })).text);
    assert.equal(failed.ok, true);
    const stillThere = toolJson((await post(db, CHIEF_TOKEN, {
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: { name: "get_approved_updates" },
    })).text);
    assert.equal((stillThere.updates as unknown[]).length, 1);

    const applied = toolJson((await post(db, CHIEF_TOKEN, {
      jsonrpc: "2.0",
      id: 6,
      method: "tools/call",
      params: {
        name: "acknowledge_update",
        arguments: { id: rows[0]?.id, hash: contentHash, status: "applied" },
      },
    })).text);
    assert.equal(applied.ok, true);
    const gone = toolJson((await post(db, CHIEF_TOKEN, {
      jsonrpc: "2.0",
      id: 7,
      method: "tools/call",
      params: { name: "get_approved_updates" },
    })).text);
    assert.deepEqual(gone.updates, []);

    const mismatch = toolJson((await post(db, CHIEF_TOKEN, {
      jsonrpc: "2.0",
      id: 8,
      method: "tools/call",
      params: {
        name: "acknowledge_update",
        arguments: { id: "11111111-1111-4111-8111-111111111111", hash: "ab".repeat(32), status: "applied" },
      },
    })).text);
    assert.equal(mismatch.error, "rejected");
    assert.equal(JSON.stringify(mismatch).includes("11111111"), false);
  });

  test("stores a fixed health report and rejects an extra note", async () => {
    const { db, contentHash } = await seed();
    const ok = toolJson((await post(db, CHIEF_TOKEN, {
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: {
        name: "submit_health_report",
        arguments: {
          reportVersion: 1,
          weekStart: "2026-12-01",
          weekEnd: "2026-12-07",
          botLabel: "chief",
          routines: [{ id: "weekly_update", expected: 1, successful: 1, failed: 0 }],
          connectors: [{ id: "gmail", status: "needs_sign_in" }],
          approvalsWaitingOver24h: 2,
          errorCodes: ["routine_failed"],
          appliedUpdates: [{ version: "1.0.0", hash: contentHash }],
          lastMemoryCleanup: "2026-12-01",
          lastStopAllTest: null,
        },
      },
    })).text);
    assert.equal(ok.ok, true);
    const bad = parseMcp((await post(db, CHIEF_TOKEN, {
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: {
        name: "submit_health_report",
        arguments: { note: "Jane sent the invoice", reportVersion: 1 },
      },
    })).text);
    assert.equal(bad.result?.isError, true);
    const stored = db.prepare("SELECT COUNT(*) AS n FROM health_reports").get() as { n: number };
    assert.equal(stored.n, 1);
    const saved = db.prepare("SELECT report_json FROM health_reports").get() as { report_json: string };
    assert.equal(saved.report_json.includes("Jane"), false);
  });

  test("mailbox tools are limited to the mailbox identity and do not echo a rejected link", async () => {
    const { db } = await seed();
    const claudeTools = parseMcp((await post(db, CLAUDE_TOKEN, { jsonrpc: "2.0", id: 1, method: "tools/list" })).text);
    const names = ((claudeTools.result?.tools ?? []) as Array<{ name: string }>).map((tool) => tool.name).sort();
    assert.deepEqual(names, ["acknowledge_item", "list_items", "post_item"]);

    const denied = parseMcp((await post(db, CLAUDE_TOKEN, {
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "get_approved_updates" },
    })).text);
    assert.ok(denied.error || denied.result?.isError);

    const body = "Please review this request.";
    const title = "Weekly request";
    const hash = hashMaterial(itemHashMaterial("request", "chief", title, body));
    const posted = toolJson((await post(db, CLAUDE_TOKEN, {
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "post_item", arguments: { type: "request", to: "chief", title, body, hash } },
    })).text);
    assert.equal(posted.ok, true);

    const own = toolJson((await post(db, CLAUDE_TOKEN, {
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "list_items" },
    })).text);
    assert.deepEqual(own.items, []);

    const incoming = toolJson((await post(db, CHIEF_TOKEN, {
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: { name: "list_items" },
    })).text);
    const items = incoming.items as Array<{ id: string; from: string; hash: string; text: string }>;
    assert.equal(items.length, 1);
    assert.equal(items[0]?.from, "claude");
    assert.equal(items[0]?.hash, hash);

    const acked = toolJson((await post(db, CHIEF_TOKEN, {
      jsonrpc: "2.0",
      id: 6,
      method: "tools/call",
      params: { name: "acknowledge_item", arguments: { id: items[0]?.id, hash, status: "reviewed" } },
    })).text);
    assert.equal(acked.ok, true);
    const cleared = toolJson((await post(db, CHIEF_TOKEN, {
      jsonrpc: "2.0",
      id: 7,
      method: "tools/call",
      params: { name: "list_items" },
    })).text);
    assert.deepEqual(cleared.items, []);

    const link = parseMcp((await post(db, CLAUDE_TOKEN, {
      jsonrpc: "2.0",
      id: 8,
      method: "tools/call",
      params: {
        name: "post_item",
        arguments: {
          type: "spec",
          to: "chief",
          title: "Spec",
          body: "Open https://example.com/secret",
          hash: "cd".repeat(32),
        },
      },
    })).text);
    const linkText = JSON.stringify(link);
    assert.equal(link.result?.isError, true);
    assert.equal(linkText.includes("example.com"), false);
    const stored = db.prepare("SELECT COUNT(*) AS n FROM mailbox_items").get() as { n: number };
    assert.equal(stored.n, 1);
  });

  test("a paused client gets the same 401 as a missing token", async () => {
    const { db } = await seed();
    db.exec("UPDATE clients SET paused = 1 WHERE id = 'chief'");
    const response = await post(db, CHIEF_TOKEN, { jsonrpc: "2.0", id: 1, method: "tools/list" });
    const missing = await post(db, null, { jsonrpc: "2.0", id: 1, method: "tools/list" });
    assert.equal(response.status, 401);
    assert.equal(response.text, missing.text);
  });

  test("authenticated requests to other paths are 404", async () => {
    const { db } = await seed();
    const response = await post(db, CHIEF_TOKEN, { jsonrpc: "2.0", id: 1, method: "tools/list" }, "/");
    assert.equal(response.status, 404);
  });
});
