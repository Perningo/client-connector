import type { Sql } from "./types";

export const WINDOW_MS = 60_000;
export const CLIENT_MAX = 60;
export const IP_MAX = 120;

const IPV4 = /^(?:\d{1,3}\.){3}\d{1,3}$/;

export function windowStart(now = Date.now()): number {
  return Math.floor(now / WINDOW_MS) * WINDOW_MS;
}

function expandIpv6(ip: string): string[] | null {
  const lower = ip.toLowerCase();
  if (!/^[0-9a-f:]+$/.test(lower)) return null;
  const halves = lower.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  if (left.length + right.length > 8) return null;
  const missing = 8 - left.length - right.length;
  const groups = [...left, ...Array.from({ length: missing }, () => "0"), ...right];
  if (groups.length !== 8) return null;
  return groups.map((group) => group.padStart(4, "0"));
}

export function clientIp(request: Request): string {
  const value = request.headers.get("cf-connecting-ip")?.trim().toLowerCase() ?? "";
  if (value.includes(":")) {
    const groups = expandIpv6(value);
    if (!groups) return "unknown";
    return `${groups.slice(0, 4).join(":")}::/64`;
  }
  if (IPV4.test(value)) return value;
  return "unknown";
}

function bindNamed(sql: string, values: Record<string, string | number>): { text: string; params: Array<string | number> } {
  const params: Array<string | number> = [];
  const text = sql.replace(/:([a-zA-Z]+)/g, (_match, name: string) => {
    const value = values[name];
    if (value === undefined) throw new Error(`Missing SQL value ${name}`);
    params.push(value);
    return "?";
  });
  return { text, params };
}

const UPSERT = `
INSERT INTO rate_counters (bucket, window_start, count, prev_window, prev_count, last_ok)
VALUES (:bucket, :start, 1, :prevStart, 0, 1)
ON CONFLICT(bucket) DO UPDATE SET
  prev_count = CASE
    WHEN rate_counters.window_start = :start THEN rate_counters.prev_count
    WHEN rate_counters.window_start = :prevStart THEN rate_counters.count
    ELSE 0 END,
  prev_window = CASE
    WHEN rate_counters.window_start = :start THEN rate_counters.prev_window
    ELSE rate_counters.window_start END,
  last_ok = CASE
    WHEN rate_counters.window_start = :start AND ((:weight * rate_counters.prev_count) + rate_counters.count) < :max THEN 1
    WHEN rate_counters.window_start = :start THEN 0
    WHEN rate_counters.window_start = :prevStart AND (:weight * rate_counters.count) < :max THEN 1
    WHEN rate_counters.window_start = :prevStart THEN 0
    ELSE 1 END,
  count = CASE
    WHEN rate_counters.window_start = :start AND ((:weight * rate_counters.prev_count) + rate_counters.count) < :max THEN rate_counters.count + 1
    WHEN rate_counters.window_start = :start THEN rate_counters.count
    WHEN rate_counters.window_start = :prevStart AND (:weight * rate_counters.count) < :max THEN 1
    WHEN rate_counters.window_start = :prevStart THEN 0
    ELSE 1 END,
  window_start = :start
RETURNING last_ok`;

export async function allowBucket(db: Sql, bucket: string, max: number, now = Date.now()): Promise<boolean> {
  const start = windowStart(now);
  const elapsed = Math.min(WINDOW_MS, Math.max(0, now - start));
  const weight = (WINDOW_MS - elapsed) / WINDOW_MS;
  const bound = bindNamed(UPSERT, { bucket, start, prevStart: start - WINDOW_MS, weight, max });
  const rows = await db.all<{ last_ok: number }>(bound.text, bound.params);
  return rows[0]?.last_ok === 1;
}

const memoryHits = new Map<string, number[]>();

export function allowInMemory(bucket: string, max: number, now = Date.now()): boolean {
  const recent = (memoryHits.get(bucket) ?? []).filter((at) => now - at < WINDOW_MS);
  if (recent.length >= max) {
    memoryHits.set(bucket, recent);
    return false;
  }
  recent.push(now);
  memoryHits.set(bucket, recent);
  if (memoryHits.size > 10_000) {
    const oldest = memoryHits.keys().next().value;
    if (oldest !== undefined) memoryHits.delete(oldest);
  }
  return true;
}
