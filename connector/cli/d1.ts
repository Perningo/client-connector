import { execFile } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";

const execFileAsync = promisify(execFile);

export const connectorRoot = fileURLToPath(new URL("..", import.meta.url));

export interface D1Call {
  local: boolean;
  persistTo?: string;
}

/** True when every statement is a SELECT, so the call only reads. */
export function isReadOnlySql(sql: string): boolean {
  const parts = sql
    .split(";")
    .map((part) => part.trim())
    .filter((part) => part !== "");
  return parts.length > 0 && parts.every((part) => /^select\b/i.test(part));
}

export async function executeSql(sql: string, call: D1Call): Promise<unknown[][]> {
  const dir = await mkdtemp(join(tmpdir(), "client-connector-sql-"));
  const file = join(dir, "statement.sql");
  try {
    await writeFile(file, sql.endsWith("\n") ? sql : `${sql}\n`, { mode: 0o600 });
    const args = [
      join(connectorRoot, "node_modules/wrangler/bin/wrangler.js"),
      "d1",
      "execute",
      "client-connector",
      "--config",
      join(connectorRoot, "wrangler.jsonc"),
      "--cwd",
      connectorRoot,
      call.local ? "--local" : "--remote",
      "--json",
      "--yes",
      // Remote --file imports the SQL and prints only a summary, not the rows.
      // Remote reads therefore go through --command, which returns the rows.
      // Local runs and remote writes keep --file.
      ...(!call.local && isReadOnlySql(sql) ? ["--command", sql] : ["--file", file]),
    ];
    if (call.local && call.persistTo !== undefined) args.push("--persist-to", call.persistTo);
    let stdout = "";
    try {
      const result = await execFileAsync(process.execPath, args, {
        cwd: connectorRoot,
        env: { ...process.env, WRANGLER_SEND_METRICS: "false" },
        maxBuffer: 10 * 1024 * 1024,
      });
      stdout = result.stdout;
    } catch (error) {
      const failed = error as { stdout?: string; stderr?: string; message?: string };
      throw new Error(failed.stderr || failed.stdout || failed.message || "D1 command failed");
    }
    return parseD1Json(stdout);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

export function parseD1Json(stdout: string): unknown[][] {
  const start = stdout.indexOf("[\n");
  const fallback = stdout.indexOf("[{");
  const at = start === -1 ? fallback : start;
  if (at === -1) return [];
  const parsed: unknown = JSON.parse(stdout.slice(at));
  if (!Array.isArray(parsed)) return [];
  return parsed.map((entry) => {
    if (typeof entry !== "object" || entry === null || !("results" in entry)) return [];
    const results = entry.results;
    return Array.isArray(results) ? results : [];
  });
}
