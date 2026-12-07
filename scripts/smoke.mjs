import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { readFile, unlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const port = 8791;
const devVarsPath = join(root, ".dev.vars");
const token = randomBytes(32).toString("base64url");
const hash = createHash("sha256").update(token).digest("hex");

const versionSource = await readFile(join(root, "src/version.ts"), "utf8");
const version = /export const SERVER_VERSION = "([^"]+)"/.exec(versionSource)?.[1];
if (!version) throw new Error("Could not read SERVER_VERSION");

let previousDevVars = null;
try {
  previousDevVars = await readFile(devVarsPath, "utf8");
} catch (error) {
  if (!(error && typeof error === "object" && "code" in error && error.code === "ENOENT")) throw error;
}

await writeFile(devVarsPath, `TOKEN_SHA256=${hash}\n`, { mode: 0o600 });

/** @type {import("node:child_process").ChildProcess | undefined} */
let child;
let logs = "";

function stop(signal) {
  if (child?.pid === undefined) return;
  try {
    process.kill(-child.pid, signal);
  } catch {
    child.kill(signal);
  }
}

async function restoreDevVars() {
  if (previousDevVars === null) {
    await unlink(devVarsPath).catch(() => {});
    return;
  }
  await writeFile(devVarsPath, previousDevVars);
}

function parseMcp(text) {
  const trimmed = text.trim();
  if (trimmed.startsWith("{")) return JSON.parse(trimmed);
  const last = trimmed
    .split("\n")
    .filter((line) => line.startsWith("data:"))
    .map((line) => line.slice(5).trim())
    .filter(Boolean)
    .at(-1);
  if (!last) throw new Error(`No MCP payload in response: ${trimmed.slice(0, 300)}`);
  return JSON.parse(last);
}

async function post(path, body, authToken) {
  /** @type {Record<string, string>} */
  const headers = {
    "content-type": "application/json",
    accept: "application/json, text/event-stream",
  };
  if (authToken) headers.authorization = `Bearer ${authToken}`;
  const response = await fetch(`http://127.0.0.1:${port}${path}`, {
    method: "POST",
    headers,
    body: JSON.stringify(body),
  });
  return {
    status: response.status,
    text: await response.text(),
    wwwAuthenticate: response.headers.get("www-authenticate"),
  };
}

try {
  child = spawn(
    process.execPath,
    [
      join(root, "node_modules/wrangler/bin/wrangler.js"),
      "dev",
      "--local",
      "--ip",
      "127.0.0.1",
      "--port",
      String(port),
      "--inspector-port",
      "9239",
      "--show-interactive-dev-session",
      "false",
      "--log-level",
      "info",
      "--persist-to",
      join(tmpdir(), "client-connector-probe-smoke"),
    ],
    {
      cwd: root,
      detached: true,
      stdio: ["ignore", "pipe", "pipe"],
      env: { ...process.env, CI: "true", WRANGLER_SEND_METRICS: "false" },
    },
  );
  child.stdout?.on("data", (chunk) => {
    logs += chunk.toString();
  });
  child.stderr?.on("data", (chunk) => {
    logs += chunk.toString();
  });

  const deadline = Date.now() + 120_000;
  let ready = false;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) throw new Error(`wrangler dev exited early (${child.exitCode})\n${logs}`);
    try {
      const probe = await post("/mcp", { jsonrpc: "2.0", id: 0, method: "ping" }, null);
      if (probe.status === 401) {
        ready = true;
        break;
      }
    } catch {
      // The server is still starting.
    }
    await delay(300);
  }
  if (!ready) throw new Error(`wrangler dev did not accept requests\n${logs}`);

  const initParams = {
    protocolVersion: "2025-11-25",
    capabilities: {},
    clientInfo: { name: "probe-smoke", version: "0.1.0" },
  };
  const missing = await post("/mcp", { jsonrpc: "2.0", id: 1, method: "initialize", params: initParams });
  if (missing.status !== 401) throw new Error(`expected 401 without a token, got ${missing.status}: ${missing.text}`);
  if (!missing.wwwAuthenticate?.includes("Bearer")) throw new Error("401 response is missing the Bearer challenge");

  const wrong = await post(
    "/mcp",
    { jsonrpc: "2.0", id: 1, method: "initialize", params: {} },
    "not-the-token-not-the-token-not-the-token",
  );
  if (wrong.status !== 401) throw new Error(`expected 401 for a bad token, got ${wrong.status}: ${wrong.text}`);

  const initialized = await post("/mcp", { jsonrpc: "2.0", id: 1, method: "initialize", params: initParams }, token);
  const initializeBody = parseMcp(initialized.text);
  if (initialized.status !== 200 || initializeBody.result?.serverInfo?.version !== version) {
    throw new Error(`initialize failed (${initialized.status}): ${initialized.text}`);
  }

  const listed = await post("/mcp", { jsonrpc: "2.0", id: 2, method: "tools/list" }, token);
  const names = (parseMcp(listed.text).result?.tools ?? []).map((tool) => tool.name).sort();
  if (listed.status !== 200 || names.join(",") !== "list_checks,ping,record_check") {
    throw new Error(`tools/list failed (${listed.status}): ${listed.text}`);
  }

  const pinged = await post(
    "/mcp",
    { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "ping", arguments: {} } },
    token,
  );
  const pingText = parseMcp(pinged.text).result?.content?.[0]?.text;
  const ping = pingText ? JSON.parse(pingText) : null;
  if (pinged.status !== 200 || ping?.version !== version || typeof ping?.time !== "string") {
    throw new Error(`ping failed (${pinged.status}): ${pinged.text}`);
  }

  const recorded = await post(
    "/mcp",
    { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "record_check", arguments: { label: "routine" } } },
    token,
  );
  if (recorded.status !== 200 || parseMcp(recorded.text).result?.content?.[0]?.text !== '{"ok":true}') {
    throw new Error(`record_check failed (${recorded.status}): ${recorded.text}`);
  }

  const listedChecks = await post(
    "/mcp",
    { jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "list_checks", arguments: {} } },
    token,
  );
  const checksText = parseMcp(listedChecks.text).result?.content?.[0]?.text ?? "{}";
  const checks = JSON.parse(checksText).checks;
  if (!Array.isArray(checks) || checks[0]?.label !== "routine" || checks[0]?.tool !== "record_check") {
    throw new Error(`list_checks failed (${listedChecks.status}): ${listedChecks.text}`);
  }

  console.log(
    `smoke ok: initialize, tools/list, and ping succeeded with a bearer token; missing and wrong tokens returned 401; record_check persisted in local KV (server ${version})`,
  );
} finally {
  stop("SIGTERM");
  await delay(500);
  if (child?.pid !== undefined && child.exitCode === null) stop("SIGKILL");
  await restoreDevVars();
}
