import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { once } from "node:events";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const port = 8793;
const home = await mkdtemp(join(tmpdir(), "client-connector-home-"));
const persist = await mkdtemp(join(tmpdir(), "client-connector-persist-"));
const bodyFile = join(home, "update.txt");
const env = {
  ...process.env,
  HOME: home,
  CI: "true",
  WRANGLER_SEND_METRICS: "false",
};
const tsx = join(root, "node_modules/tsx/dist/cli.mjs");
const wrangler = join(root, "node_modules/wrangler/bin/wrangler.js");

function redact(text) {
  return text.replace(/TOKEN=\S+/g, "TOKEN=[redacted]");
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
  if (!last) throw new Error(`No MCP payload: ${trimmed.slice(0, 300)}`);
  return JSON.parse(last);
}

async function run(command, args) {
  const child = spawn(command, args, { cwd: root, env, stdio: ["ignore", "pipe", "pipe"] });
  let stdout = "";
  let stderr = "";
  child.stdout?.on("data", (chunk) => {
    stdout += chunk.toString();
  });
  child.stderr?.on("data", (chunk) => {
    stderr += chunk.toString();
  });
  const [code] = await once(child, "exit");
  if (code !== 0) throw new Error(`${args.join(" ")} failed (${code})\n${redact(stderr)}\n${redact(stdout)}`);
  return stdout;
}

function connectorArgs(args) {
  return [tsx, "cli/main.ts", ...args, "--local", "--persist-to", persist];
}

async function post(path, body, token) {
  const headers = {
    "content-type": "application/json",
    accept: "application/json, text/event-stream",
  };
  if (token) headers.authorization = `Bearer ${token}`;
  const response = await fetch(`http://127.0.0.1:${port}${path}`, {
    method: "POST",
    headers,
    body: JSON.stringify(body),
  });
  return { status: response.status, text: await response.text() };
}

function toolJson(text) {
  const content = parseMcp(text).result?.content;
  const raw = content?.[0]?.text;
  if (typeof raw !== "string") throw new Error(`No tool text: ${text.slice(0, 400)}`);
  return JSON.parse(raw);
}

/** @type {import("node:child_process").ChildProcess | undefined} */
let child;

function stop(signal) {
  if (child?.pid === undefined) return;
  try {
    process.kill(-child.pid, signal);
  } catch {
    child.kill(signal);
  }
}

try {
  await run(process.execPath, [tsx, "cli/main.ts", "login"]);
  await run(process.execPath, [
    wrangler,
    "d1",
    "migrations",
    "apply",
    "client-connector",
    "--local",
    "--persist-to",
    persist,
    "--force",
  ]);
  await run(process.execPath, connectorArgs([
    "create-client",
    "--id",
    "chief",
    "--access",
    "both",
    "--bot-label",
    "chief",
    "--routine",
    "weekly_update",
    "--connector",
    "gmail",
  ]));
  await run(process.execPath, connectorArgs(["create-client", "--id", "claude", "--access", "mailbox"]));
  const chiefFile = join(home, "chief.token");
  const claudeFile = join(home, "claude.token");
  await run(process.execPath, connectorArgs(["mint-token", "--id", "chief", "--out-file", chiefFile]));
  await run(process.execPath, connectorArgs(["mint-token", "--id", "claude", "--out-file", claudeFile]));
  const { readFile } = await import("node:fs/promises");
  const chiefToken = /^TOKEN=(.+)$/m.exec(await readFile(chiefFile, "utf8"))?.[1];
  const claudeToken = /^TOKEN=(.+)$/m.exec(await readFile(claudeFile, "utf8"))?.[1];
  if (!chiefToken || !claudeToken) throw new Error("mint-token did not print a token");

  const keyDir = join(home, "keys");
  await run(process.execPath, [tsx, "cli/main.ts", "keygen", "--out", keyDir]);
  await run(process.execPath, connectorArgs(["register-key", "--out", keyDir]));
  const { readFile: readKeyFile } = await import("node:fs/promises");
  const signingKeyId = (await readKeyFile(join(keyDir, "key.id"), "utf8")).trim();
  const signingPublicKey = (await readKeyFile(join(keyDir, "public.key"), "utf8")).trim();
  const summary = "Plain English summary.";
  const body = "The approver reads this text and decides.";
  await writeFile(bodyFile, body);
  await run(process.execPath, connectorArgs([
    "publish",
    "--version",
    "1.0.0",
    "--summary",
    summary,
    "--body-file",
    bodyFile,
    "--client",
    "chief",
    "--out",
    keyDir,
  ]));

  child = spawn(process.execPath, [
    wrangler,
    "dev",
    "--local",
    "--ip",
    "127.0.0.1",
    "--port",
    String(port),
    "--inspector-port",
    "9241",
    "--persist-to",
    persist,
    "--var",
    `SIGNING_KEY_ID:${signingKeyId}`,
    "--var",
    `SIGNING_PUBLIC_KEY:${signingPublicKey}`,
    "--show-interactive-dev-session",
    "false",
    "--log-level",
    "info",
  ], { cwd: root, env, detached: true, stdio: ["ignore", "pipe", "pipe"] });
  let logs = "";
  child.stdout?.on("data", (chunk) => {
    logs += chunk.toString();
  });
  child.stderr?.on("data", (chunk) => {
    logs += chunk.toString();
  });

  const deadline = Date.now() + 120_000;
  let ready = false;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) throw new Error(`wrangler dev exited (${child.exitCode})\n${logs}`);
    try {
      const probe = await post("/mcp", { jsonrpc: "2.0", id: 0, method: "initialize", params: {} }, null);
      if (probe.status === 401) {
        ready = true;
        break;
      }
    } catch {
      // still starting
    }
    await delay(300);
  }
  if (!ready) throw new Error(`wrangler dev did not start\n${logs}`);

  const missing = await post("/mcp", { jsonrpc: "2.0", id: 1, method: "tools/list" }, null);
  if (missing.status !== 401) throw new Error(`expected 401, got ${missing.status}`);
  const wrong = await post("/mcp", { jsonrpc: "2.0", id: 1, method: "tools/list" }, `${chiefToken}not-the-token`);
  if (wrong.status !== 401) throw new Error(`expected 401 for a bad token, got ${wrong.status}`);

  const init = await post("/mcp", {
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: {
      protocolVersion: "2025-11-25",
      capabilities: {},
      clientInfo: { name: "smoke", version: "0.1.0" },
    },
  }, chiefToken);
  if (init.status !== 200 || parseMcp(init.text).result?.serverInfo?.name !== "client-connector") {
    throw new Error(`initialize failed (${init.status}): ${init.text.slice(0, 400)}`);
  }

  const tools = parseMcp((await post("/mcp", { jsonrpc: "2.0", id: 2, method: "tools/list" }, chiefToken)).text);
  const names = (tools.result?.tools ?? []).map((tool) => tool.name).sort().join(",");
  if (names !== "acknowledge_item,acknowledge_update,get_approved_updates,list_items,post_item,submit_health_report") {
    throw new Error(`unexpected tools: ${names}`);
  }

  const updates = toolJson((await post("/mcp", {
    jsonrpc: "2.0",
    id: 3,
    method: "tools/call",
    params: { name: "get_approved_updates", arguments: {} },
  }, chiefToken)).text);
  const update = updates.updates?.[0];
  if (
    update?.version !== "1.0.0" ||
    update.summary !== summary ||
    update.text !== body ||
    typeof update.hash !== "string" ||
    typeof update.signature !== "string" ||
    typeof update.keyId !== "string"
  ) {
    throw new Error(`get_approved_updates failed: ${JSON.stringify({ version: update?.version, hasSignature: typeof update?.signature })}`);
  }

  const health = toolJson((await post("/mcp", {
    jsonrpc: "2.0",
    id: 4,
    method: "tools/call",
    params: {
      name: "submit_health_report",
      arguments: {
        reportVersion: 1,
        weekStart: "2026-12-01",
        weekEnd: "2026-12-07",
        botLabel: "chief",
        routines: [{ id: "weekly_update", expected: 1, successful: 1, failed: 0 }],
        connectors: [{ id: "gmail", status: "ok" }],
        approvalsWaitingOver24h: 0,
        errorCodes: [],
        appliedUpdates: [{ version: "1.0.0", hash: update.hash }],
        lastMemoryCleanup: null,
        lastStopAllTest: null,
      },
    },
  }, chiefToken)).text);
  if (health.ok !== true) throw new Error(`submit_health_report failed: ${JSON.stringify(health)}`);

  const rejected = parseMcp((await post("/mcp", {
    jsonrpc: "2.0",
    id: 5,
    method: "tools/call",
    params: { name: "submit_health_report", arguments: { note: "a free text note" } },
  }, chiefToken)).text);
  if (rejected.result?.isError !== true) throw new Error("free text health report was accepted");

  const acked = toolJson((await post("/mcp", {
    jsonrpc: "2.0",
    id: 6,
    method: "tools/call",
    params: {
      name: "acknowledge_update",
      arguments: { id: update.id, hash: update.hash, status: "applied" },
    },
  }, chiefToken)).text);
  if (acked.ok !== true) throw new Error(`acknowledge_update failed: ${JSON.stringify(acked)}`);
  const afterAck = toolJson((await post("/mcp", {
    jsonrpc: "2.0",
    id: 7,
    method: "tools/call",
    params: { name: "get_approved_updates" },
  }, chiefToken)).text);
  if ((afterAck.updates ?? []).length !== 0) throw new Error("applied update was still returned");

  const claudeTools = (parseMcp((await post("/mcp", { jsonrpc: "2.0", id: 8, method: "tools/list" }, claudeToken)).text).result?.tools ?? [])
    .map((tool) => tool.name)
    .sort()
    .join(",");
  if (claudeTools !== "acknowledge_item,list_items,post_item") throw new Error(`claude tools: ${claudeTools}`);

  const itemTitle = "Weekly request";
  const itemBody = "Please review this request.";
  const itemHash = createHash("sha256").update(`request\nchief\n${itemTitle}\n${itemBody}`).digest("hex");
  const posted = toolJson((await post("/mcp", {
    jsonrpc: "2.0",
    id: 9,
    method: "tools/call",
    params: { name: "post_item", arguments: { type: "request", to: "chief", title: itemTitle, body: itemBody, hash: itemHash } },
  }, claudeToken)).text);
  if (posted.ok !== true) throw new Error(`post_item failed: ${JSON.stringify(posted)}`);

  const senderList = toolJson((await post("/mcp", {
    jsonrpc: "2.0",
    id: 13,
    method: "tools/call",
    params: { name: "list_items" },
  }, claudeToken)).text);
  if ((senderList.items ?? []).length !== 0) throw new Error("sender saw an item addressed to someone else");

  const hidden = await fetch(`http://127.0.0.1:${port}/.well-known/oauth-protected-resource`);
  if (hidden.status !== 404) throw new Error(`expected 404 for .well-known, got ${hidden.status}`);

  const clients = await run(process.execPath, connectorArgs(["list-clients"]));
  if (clients.includes(chiefToken) || clients.includes(claudeToken) || clients.includes("TOKEN=")) {
    throw new Error("list-clients printed a token");
  }

  const listed = toolJson((await post("/mcp", {
    jsonrpc: "2.0",
    id: 10,
    method: "tools/call",
    params: { name: "list_items" },
  }, chiefToken)).text);
  const item = listed.items?.[0];
  if (item?.from !== "claude" || item.hash !== itemHash || item.text !== itemBody) {
    throw new Error(`list_items failed: ${JSON.stringify(listed)}`);
  }
  const itemAck = toolJson((await post("/mcp", {
    jsonrpc: "2.0",
    id: 11,
    method: "tools/call",
    params: { name: "acknowledge_item", arguments: { id: item.id, hash: item.hash, status: "reviewed" } },
  }, chiefToken)).text);
  if (itemAck.ok !== true) throw new Error(`acknowledge_item failed: ${JSON.stringify(itemAck)}`);

  const acks = await run(process.execPath, connectorArgs(["acks"]));
  if (!acks.includes("applied")) throw new Error(`acks did not list the applied update: ${acks}`);
  const reports = await run(process.execPath, connectorArgs(["health"]));
  if (!reports.includes("weekly_update") || reports.includes("free text")) {
    throw new Error(`health report was not stored: ${reports}`);
  }

  await run(process.execPath, connectorArgs(["pause", "--id", "chief"]));
  const paused = await post("/mcp", { jsonrpc: "2.0", id: 12, method: "tools/list" }, chiefToken);
  if (paused.status !== 401) throw new Error(`expected 401 when paused, got ${paused.status}: ${paused.text}`);

  console.log("smoke ok: auth, update tools, mailbox tools, and the operator CLI against local D1");
} finally {
  stop("SIGTERM");
  await delay(400);
  if (child?.pid !== undefined && child.exitCode === null) stop("SIGKILL");
  await rm(home, { recursive: true, force: true });
  await rm(persist, { recursive: true, force: true });
}
