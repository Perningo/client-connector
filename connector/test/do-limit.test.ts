import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { DatabaseSync } from "node:sqlite";
import worker from "../src/index";
import { DO_LIMIT, RateLimitCounter, withinDoLimit, type RateLimitNamespace } from "../src/do-limit";
import { asD1, openDb } from "./sqlite";

/** In-memory stand-in for Durable Object SQLite storage. */
function fakeStorage() {
  const db = new DatabaseSync(":memory:");
  let alarm: number | null = null;
  let deleted = false;
  return {
    storage: {
      sql: {
        exec(query: string, ...bindings: Array<string | number>) {
          const stmt = db.prepare(query);
          if (/^\s*(select|pragma)/i.test(query)) {
            const rows = stmt.all(...(bindings as never[])) as Array<Record<string, unknown>>;
            return { toArray: () => rows };
          }
          stmt.run(...(bindings as never[]));
          return { toArray: () => [] };
        },
      },
      async setAlarm(t: number) {
        alarm = t;
      },
      async deleteAll() {
        deleted = true;
        db.exec("DELETE FROM hits");
      },
    },
    alarm: () => alarm,
    deleted: () => deleted,
    count: () => Number((db.prepare("SELECT COUNT(*) AS n FROM hits").get() as { n: number }).n),
  };
}

/** Namespace that routes each name to its own RateLimitCounter, like Durable Objects do. */
function fakeNamespace(): RateLimitNamespace & { names: string[] } {
  const objects = new Map<string, RateLimitCounter>();
  const names: string[] = [];
  return {
    names,
    idFromName(name: string) {
      names.push(name);
      return name;
    },
    get(id: unknown) {
      const name = String(id);
      let obj = objects.get(name);
      if (!obj) {
        obj = new RateLimitCounter(fakeStorage() as never);
        objects.set(name, obj);
      }
      return obj;
    },
  };
}

function post(ip: string, token?: string): Request {
  const headers: Record<string, string> = { "content-type": "application/json", "cf-connecting-ip": ip };
  if (token !== undefined) headers.authorization = `Bearer ${token}`;
  return new Request("https://connector.example/mcp", {
    method: "POST",
    headers,
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
  });
}

describe("Durable Object rate limiter", () => {
  test("allows 60 hits in a window, rejects the 61st, and recovers after the window", async () => {
    const fs = fakeStorage();
    const counter = new RateLimitCounter(fs as never);
    const t0 = 1_800_000_000_000;
    for (let i = 0; i < DO_LIMIT; i++) assert.equal(await counter.hit(t0 + i), true);
    assert.equal(await counter.hit(t0 + 100), false);
    assert.equal(fs.count(), DO_LIMIT, "rejected hits are not stored");
    assert.equal(await counter.hit(t0 + 60_001 + DO_LIMIT), true, "sliding window frees old hits");
    assert.ok((fs.alarm() ?? 0) > t0);
  });

  test("alarm clears storage once the key is idle", async () => {
    const fs = fakeStorage();
    const counter = new RateLimitCounter(fs as never);
    await counter.hit(Date.now() - 120_000);
    await counter.alarm();
    assert.equal(fs.deleted(), true);
    assert.equal(fs.count(), 0);
  });

  test("worker returns 429 after 60 requests from one IP, before auth, and other IPs are separate", async () => {
    const env = { DB: asD1(openDb()), RATE_LIMITER: fakeNamespace() };
    for (let i = 0; i < DO_LIMIT; i++) assert.equal((await worker.fetch(post("203.0.113.5"), env)).status, 401);
    const blocked = await worker.fetch(post("203.0.113.5"), env);
    assert.equal(blocked.status, 429);
    assert.equal(blocked.headers.get("retry-after"), "60");
    assert.equal((await worker.fetch(post("203.0.113.6"), env)).status, 401);
  });

  test("per-token limit keys by token hash, never the raw token", async () => {
    const ns = fakeNamespace();
    const env = { DB: asD1(openDb()), RATE_LIMITER: ns };
    const raw = "x".repeat(40);
    for (let i = 0; i < DO_LIMIT; i++) {
      assert.equal((await worker.fetch(post(`198.51.100.${i + 1}`, raw), env)).status, 401);
    }
    assert.equal((await worker.fetch(post("198.51.100.200", raw), env)).status, 429);
    assert.equal((await worker.fetch(post("198.51.100.201", "y".repeat(40)), env)).status, 401);
    const tokenKeys = ns.names.filter((n) => n.startsWith("token:"));
    assert.ok(tokenKeys.length > 0);
    for (const k of tokenKeys) {
      assert.match(k, /^token:[0-9a-f]{64}$/);
      assert.equal(k.includes(raw), false);
    }
  });

  test("fails open when the Durable Object errors or is not bound", async () => {
    const db = openDb();
    const broken: RateLimitNamespace = {
      idFromName: (n) => n,
      get: () => ({
        fetch: async () => {
          throw new Error("down");
        },
      }),
    };
    assert.equal((await worker.fetch(post("203.0.113.9"), { DB: asD1(db), RATE_LIMITER: broken })).status, 401);
    assert.equal(await withinDoLimit(broken, "ip:203.0.113.9"), true);
    assert.equal((await worker.fetch(post("203.0.113.9"), { DB: asD1(db) })).status, 401);
  });
});
