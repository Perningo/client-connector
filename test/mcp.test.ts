import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { describe, test } from "node:test";
import worker, { type Env } from "../src/index";
import { CHECKS_KEPT, type CheckKv } from "../src/checks";
import { SERVER_NAME, SERVER_VERSION } from "../src/version";

const TOKEN = "local-test-token-not-a-secret-0123456789";
const HASH = createHash("sha256").update(TOKEN).digest("hex");

function memoryKv(): CheckKv & { snapshot(): string | undefined } {
  const data = new Map<string, string>();
  return {
    async get(key) {
      return data.get(key) ?? null;
    },
    async put(key, value) {
      data.set(key, value);
    },
    snapshot() {
      return data.get("checks:v1");
    },
  };
}

function env(overrides: Partial<Env> = {}, store = memoryKv()): Env & { store: typeof store } {
  return {
    TOKEN_SHA256: HASH,
    CHECKS: store,
    ...overrides,
    store,
  };
}

function parseMcp(text: string): { result?: Record<string, unknown>; error?: { code: number; message: string } } {
  const trimmed = text.trim();
  const payload = trimmed.startsWith("{")
    ? trimmed
    : trimmed
        .split("\n")
        .filter((line) => line.startsWith("data:"))
        .map((line) => line.slice(5).trim())
        .at(-1);
  if (!payload) throw new Error(`No MCP payload: ${trimmed}`);
  return JSON.parse(payload) as { result?: Record<string, unknown>; error?: { code: number; message: string } };
}

async function post(target: Env, token: string | null, message: unknown, path = "/mcp", method = "POST") {
  const headers = new Headers({
    "content-type": "application/json",
    accept: "application/json, text/event-stream",
  });
  if (token !== null) headers.set("authorization", `Bearer ${token}`);
  const response = await worker.fetch(
    new Request(`https://probe.example${path}`, {
      method,
      headers,
      body: method === "GET" || method === "DELETE" ? undefined : JSON.stringify(message),
    }),
    target,
  );
  const text = await response.text();
  return { response, text };
}

function toolText(body: { result?: Record<string, unknown> }): string {
  const content = body.result?.content as Array<{ text?: string }> | undefined;
  const text = content?.[0]?.text;
  if (typeof text !== "string") throw new Error("tool result has no text");
  return text;
}

describe("worker auth", () => {
  test("rejects a missing or wrong token with 401 and does not store a check", async () => {
    const target = env();
    const missing = await post(target, null, { jsonrpc: "2.0", id: 1, method: "tools/list" });
    assert.equal(missing.response.status, 401);
    assert.equal(missing.text, "Unauthorized");
    assert.match(missing.response.headers.get("www-authenticate") ?? "", /Bearer/);
    assert.equal(missing.text.includes(TOKEN), false);

    const wrong = await post(target, `${TOKEN}x`, { jsonrpc: "2.0", id: 1, method: "tools/list" });
    assert.equal(wrong.response.status, 401);
    assert.equal(target.store.snapshot(), undefined);
  });

  test("rejects a token sent anywhere except the Authorization header", async () => {
    const target = env();
    const query = await post(target, null, { jsonrpc: "2.0", id: 1, method: "ping" }, `/mcp?access_token=${TOKEN}`);
    assert.equal(query.response.status, 401);
    const bodyToken = await post(target, null, { authorization: `Bearer ${TOKEN}` });
    assert.equal(bodyToken.response.status, 401);
  });

  test("returns 500 when the hash secret is missing or not a sha256 hex", async () => {
    for (const tokenSha256 of [undefined, "", "not-a-hash"]) {
      const response = await post(env({ TOKEN_SHA256: tokenSha256 }), TOKEN, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/list",
      });
      assert.equal(response.response.status, 500);
      assert.equal(response.text, "Auth is not configured");
      assert.equal(response.text.includes(TOKEN), false);
    }
  });

  test("accepts a hash with uppercase hex and a trailing newline", async () => {
    const target = env({ TOKEN_SHA256: `\n${HASH.toUpperCase()}\n` });
    const response = await post(target, TOKEN, { jsonrpc: "2.0", id: 1, method: "tools/list" });
    assert.equal(response.response.status, 200);
  });

  test("returns 401 for every unauthenticated path and 404 for an authenticated non-mcp path", async () => {
    const target = env();
    const hidden = await post(target, null, {}, "/");
    assert.equal(hidden.response.status, 401);
    const found = await post(target, TOKEN, {}, "/");
    assert.equal(found.response.status, 404);
    const slash = await post(target, TOKEN, { jsonrpc: "2.0", id: 1, method: "tools/list" }, "/mcp/");
    assert.equal(slash.response.status, 404);
  });

  test("returns 500 when KV is not bound", async () => {
    const response = await post(env({ CHECKS: undefined }), TOKEN, { jsonrpc: "2.0", id: 1, method: "tools/list" });
    assert.equal(response.response.status, 500);
    assert.equal(response.text, "Check storage is not configured");
  });
});

describe("mcp tools", () => {
  test("initialize and tools/list advertise strict schemas", async () => {
    const target = env();
    const initialized = await post(target, TOKEN, {
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion: "2025-11-25",
        capabilities: {},
        clientInfo: { name: "probe-test", version: "0.1.0" },
      },
    });
    assert.equal(initialized.response.status, 200);
    const initBody = parseMcp(initialized.text);
    const serverInfo = initBody.result?.serverInfo as { name?: string; version?: string };
    assert.equal(serverInfo.name, SERVER_NAME);
    assert.equal(serverInfo.version, SERVER_VERSION);

    const listed = await post(target, TOKEN, { jsonrpc: "2.0", id: 2, method: "tools/list" });
    const tools = (parseMcp(listed.text).result?.tools ?? []) as Array<{
      name: string;
      inputSchema: { additionalProperties?: boolean; properties?: Record<string, { enum?: string[] }>; required?: string[] };
    }>;
    assert.deepEqual(tools.map((tool) => tool.name).sort(), ["list_checks", "ping", "record_check"]);
    for (const tool of tools) {
      assert.equal(tool.inputSchema.additionalProperties, false);
    }
    const record = tools.find((tool) => tool.name === "record_check");
    assert.deepEqual(record?.inputSchema.properties?.label?.enum, ["manual", "routine"]);
    assert.deepEqual(record?.inputSchema.required, ["label"]);
    assert.deepEqual(tools.find((tool) => tool.name === "ping")?.inputSchema.properties, {});
  });

  test("ping returns the time and version and stores nothing", async () => {
    const target = env();
    const response = await post(target, TOKEN, {
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "ping" },
    });
    const body = JSON.parse(toolText(parseMcp(response.text))) as { time: string; version: string };
    assert.equal(body.version, SERVER_VERSION);
    assert.match(body.time, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
    assert.deepEqual(Object.keys(body).sort(), ["time", "version"]);
    assert.equal(target.store.snapshot(), undefined);
  });

  test("record_check stores only the enum label and list_checks returns it", async () => {
    const target = env();
    const recorded = await post(target, TOKEN, {
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "record_check", arguments: { label: "manual" } },
    });
    assert.equal(toolText(parseMcp(recorded.text)), '{"ok":true}');

    const listed = await post(target, TOKEN, {
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: { name: "list_checks", arguments: {} },
    });
    const checks = JSON.parse(toolText(parseMcp(listed.text))).checks as Array<{
      timestamp: string;
      tool: string;
      label: string;
    }>;
    assert.equal(checks.length, 1);
    assert.equal(checks[0]?.tool, "record_check");
    assert.equal(checks[0]?.label, "manual");
    assert.match(checks[0]?.timestamp ?? "", /^\d{4}-\d{2}-\d{2}T/);
  });

  test("rejects free text, extra fields, and unknown labels without storing them", async () => {
    const target = env();
    const cases = [
      { name: "record_check", arguments: { label: "please record this note" } },
      { name: "record_check", arguments: { label: "manual", note: "free text" } },
      { name: "ping", arguments: { note: "free text" } },
      { name: "list_checks", arguments: { limit: 1 } },
    ];
    for (const params of cases) {
      const response = await post(target, TOKEN, { jsonrpc: "2.0", id: 6, method: "tools/call", params });
      const body = parseMcp(response.text);
      assert.equal(response.response.status, 200);
      assert.equal(body.result?.isError, true);
    }
    assert.equal(target.store.snapshot(), undefined);
  });

  test("list_checks returns at most 20 records", async () => {
    const target = env();
    for (let i = 0; i < CHECKS_KEPT + 2; i++) {
      const recorded = await post(target, TOKEN, {
        jsonrpc: "2.0",
        id: 7,
        method: "tools/call",
        params: { name: "record_check", arguments: { label: i % 2 === 0 ? "manual" : "routine" } },
      });
      assert.equal(parseMcp(recorded.text).result?.isError, undefined);
    }
    const listed = await post(target, TOKEN, {
      jsonrpc: "2.0",
      id: 8,
      method: "tools/call",
      params: { name: "list_checks" },
    });
    const checks = JSON.parse(toolText(parseMcp(listed.text))).checks as unknown[];
    assert.equal(checks.length, CHECKS_KEPT);
  });

  test("a 2026-07-28 client can call ping without initialize", async () => {
    const target = env();
    const meta = {
      "io.modelcontextprotocol/protocolVersion": "2026-07-28",
      "io.modelcontextprotocol/clientCapabilities": {},
      "io.modelcontextprotocol/clientInfo": { name: "probe-test", version: "0.1.0" },
    };
    const headers = new Headers({
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      authorization: `Bearer ${TOKEN}`,
      "mcp-protocol-version": "2026-07-28",
      "mcp-method": "tools/call",
      "mcp-name": "ping",
    });
    const response = await worker.fetch(
      new Request("https://probe.example/mcp", {
        method: "POST",
        headers,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 9,
          method: "tools/call",
          params: { name: "ping", arguments: {}, _meta: meta },
        }),
      }),
      target,
    );
    assert.equal(response.status, 200);
    const body = JSON.parse(toolText(parseMcp(await response.text()))) as { version: string };
    assert.equal(body.version, SERVER_VERSION);
  });
});
