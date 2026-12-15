/**
 * Durable Object rate limiter, one object per key (client IP, or token hash).
 *
 * SQLite-backed so it works on the Workers free plan. It stores only request
 * timestamps for its own key: no tokens, no request bodies, no IP addresses
 * beyond the object name. Old rows are deleted on every check, and an alarm
 * clears the storage once the key has been idle for a window.
 */

export const DO_LIMIT = 60;
export const DO_WINDOW_MS = 60_000;

interface SqlCursorLike {
  toArray(): Array<Record<string, unknown>>;
}

interface SqlStorageLike {
  exec(query: string, ...bindings: Array<string | number>): SqlCursorLike;
}

interface StorageLike {
  sql: SqlStorageLike;
  setAlarm(scheduledTime: number): Promise<void>;
  deleteAll(): Promise<void>;
}

interface StateLike {
  storage: StorageLike;
}

export class RateLimitCounter {
  private readonly storage: StorageLike;

  constructor(state: StateLike, _env?: unknown) {
    this.storage = state.storage;
    this.storage.sql.exec("CREATE TABLE IF NOT EXISTS hits (t INTEGER NOT NULL)");
  }

  /** Sliding window: counts hits in the last 60 s. Returns true when this request is allowed. */
  async hit(now: number = Date.now()): Promise<boolean> {
    const sql = this.storage.sql;
    sql.exec("DELETE FROM hits WHERE t <= ?", now - DO_WINDOW_MS);
    const rows = sql.exec("SELECT COUNT(*) AS n FROM hits").toArray();
    const n = Number(rows[0]?.n ?? 0);
    await this.storage.setAlarm(now + DO_WINDOW_MS + 1_000);
    if (n >= DO_LIMIT) return false;
    sql.exec("INSERT INTO hits (t) VALUES (?)", now);
    return true;
  }

  /** HTTP entry point: POST/GET https://rate-limit/hit returns {"allowed": boolean}. */
  async fetch(_request: Request): Promise<Response> {
    const allowed = await this.hit();
    return new Response(JSON.stringify({ allowed }), { headers: { "content-type": "application/json" } });
  }

  /** Idle cleanup: drop timestamps outside the window, and wipe storage when none remain. */
  async alarm(): Promise<void> {
    const sql = this.storage.sql;
    sql.exec("DELETE FROM hits WHERE t <= ?", Date.now() - DO_WINDOW_MS);
    const rows = sql.exec("SELECT COUNT(*) AS n FROM hits").toArray();
    if (Number(rows[0]?.n ?? 0) === 0) {
      await this.storage.deleteAll();
      return;
    }
    await this.storage.setAlarm(Date.now() + DO_WINDOW_MS + 1_000);
  }
}

export interface RateLimitStub {
  /** Calls the Durable Object over HTTP. Plain classes cannot use RPC, which needs DurableObject from "cloudflare:workers". */
  fetch(input: string | Request): Promise<Response>;
}

export interface RateLimitNamespace {
  idFromName(name: string): unknown;
  get(id: unknown): RateLimitStub;
}

/**
 * Returns false only when the Durable Object says the key is over its limit.
 * A missing binding or a Durable Object error allows the request (fail open):
 * the D1 per-client cap and the in-memory per-IP cap still apply, and a
 * limiter outage must not lock out the owner's own bots.
 */
export async function withinDoLimit(ns: RateLimitNamespace | undefined, key: string): Promise<boolean> {
  if (ns === undefined || typeof ns.idFromName !== "function" || typeof ns.get !== "function") return true;
  try {
    const stub = ns.get(ns.idFromName(key));
    const response = await stub.fetch("https://rate-limit/hit");
    if (!response.ok) return true;
    const body = (await response.json()) as { allowed?: unknown };
    return body.allowed !== false;
  } catch {
    return true;
  }
}
