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

interface CounterRow {
  window_start: number;
  count: number;
  prev_window: number;
  prev_count: number;
}

export async function allowBucket(db: Sql, bucket: string, max: number, now = Date.now()): Promise<boolean> {
  const start = windowStart(now);
  const row = await db.first<CounterRow>(
    `SELECT window_start, count, prev_window, prev_count FROM rate_counters WHERE bucket = ?`,
    [bucket],
  );
  let window = start;
  let count = 0;
  let prevWindow = start - WINDOW_MS;
  let prevCount = 0;
  if (row && row.window_start === start) {
    window = row.window_start;
    count = row.count;
    prevWindow = row.prev_window;
    prevCount = row.prev_count;
  } else if (row && row.window_start === start - WINDOW_MS) {
    prevWindow = row.window_start;
    prevCount = row.count;
  } else if (row && row.window_start < start) {
    prevCount = 0;
  } else if (row) {
    window = row.window_start;
    count = row.count;
    prevWindow = row.prev_window;
    prevCount = row.prev_count;
  }
  const elapsed = Math.min(WINDOW_MS, Math.max(0, now - window));
  const weight = (WINDOW_MS - elapsed) / WINDOW_MS;
  if (prevCount * weight + count >= max) return false;
  count += 1;
  await db.run(
    `INSERT INTO rate_counters (bucket, window_start, count, prev_window, prev_count) VALUES (?, ?, ?, ?, ?)
     ON CONFLICT(bucket) DO UPDATE SET
       window_start = excluded.window_start,
       count = excluded.count,
       prev_window = excluded.prev_window,
       prev_count = excluded.prev_count`,
    [bucket, window, count, prevWindow, prevCount],
  );
  return true;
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
