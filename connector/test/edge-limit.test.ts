import assert from "node:assert/strict";
import { describe, test } from "node:test";
import worker, { type RateLimiter } from "../src/index";
import { asD1, openDb } from "./sqlite";

function counting(limit: number): RateLimiter & { keys: string[] } {
  const counts = new Map<string, number>();
  const keys: string[] = [];
  return {
    keys,
    async limit({ key }) {
      keys.push(key);
      const n = (counts.get(key) ?? 0) + 1;
      counts.set(key, n);
      return { success: n <= limit };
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

describe("edge rate limits", () => {
  test("per-IP limiter returns 429 and keys by IP, other IPs are separate", async () => {
    const db = openDb();
    const ip = counting(2);
    const env = { DB: asD1(db), IP_RATE_LIMITER: ip };
    assert.equal((await worker.fetch(post("203.0.113.5"), env)).status, 401);
    assert.equal((await worker.fetch(post("203.0.113.5"), env)).status, 401);
    const blocked = await worker.fetch(post("203.0.113.5"), env);
    assert.equal(blocked.status, 429);
    assert.equal(blocked.headers.get("retry-after"), "60");
    assert.equal((await worker.fetch(post("203.0.113.6"), env)).status, 401);
    assert.deepEqual(ip.keys, ["ip:203.0.113.5", "ip:203.0.113.5", "ip:203.0.113.5", "ip:203.0.113.6"]);
  });

  test("per-token limiter keys by token hash, never the raw token", async () => {
    const db = openDb();
    const tok = counting(1);
    const env = { DB: asD1(db), TOKEN_RATE_LIMITER: tok };
    const raw = "x".repeat(40);
    assert.equal((await worker.fetch(post("203.0.113.7", raw), env)).status, 401);
    assert.equal((await worker.fetch(post("203.0.113.8", raw), env)).status, 429);
    assert.equal(tok.keys.length, 2);
    for (const k of tok.keys) {
      assert.match(k, /^token:[0-9a-f]{64}$/);
      assert.equal(k.includes(raw), false);
    }
  });

  test("a failing limiter does not break requests, and no limiter means no change", async () => {
    const db = openDb();
    const broken: RateLimiter = { limit: async () => { throw new Error("down"); } };
    assert.equal((await worker.fetch(post("203.0.113.9"), { DB: asD1(db), IP_RATE_LIMITER: broken })).status, 401);
    assert.equal((await worker.fetch(post("203.0.113.9"), { DB: asD1(db) })).status, 401);
  });
});
