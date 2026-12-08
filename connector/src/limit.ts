import type { Sql } from "./types";

export const WINDOW_MS = 60_000;
export const CLIENT_MAX = 60;
export const IP_MAX = 120;

const IP_PATTERN = /^(?:\d{1,3}\.){3}\d{1,3}$|^[0-9a-f:]{2,45}$/i;

export function windowStart(now = Date.now()): number {
  return Math.floor(now / WINDOW_MS) * WINDOW_MS;
}

export function clientIp(request: Request): string {
  const value = request.headers.get("cf-connecting-ip")?.trim() ?? "";
  if (!IP_PATTERN.test(value)) return "unknown";
  return value.toLowerCase();
}

export async function allowBucket(db: Sql, bucket: string, max: number, now = Date.now()): Promise<boolean> {
  const start = windowStart(now);
  await db.run(
    `INSERT INTO rate_counters (bucket, window_start, count) VALUES (?, ?, 1)
     ON CONFLICT(bucket) DO UPDATE SET
       count = CASE WHEN rate_counters.window_start = excluded.window_start THEN rate_counters.count + 1 ELSE 1 END,
       window_start = excluded.window_start`,
    [bucket, start],
  );
  const row = await db.first<{ count: number }>(`SELECT count FROM rate_counters WHERE bucket = ?`, [bucket]);
  return (row?.count ?? 1) <= max;
}
