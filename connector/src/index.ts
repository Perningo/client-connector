import { audit } from "./audit";
import { parseBearerToken, sha256Hex } from "./auth";
import { findClientByTokenHash, pinSigningKey } from "./db";
import { ALLOWED_RPC_METHODS, readRpc, rpcToolName, toolsFor } from "./gate";
import { genericRejected, notFound, sealResponse, sanitizeMcpBody, tooMany, unauthorized, unavailable } from "./http";
import { allowBucket, allowInMemory, clientIp, CLIENT_MAX, IP_MAX } from "./limit";
import { createConnectorHandler } from "./mcp";
import { sqlFromD1, type D1Like } from "./types";
import { MCP_PATH } from "./version";

const MAX_BODY = 16_384;

export interface RateLimiter {
  limit(options: { key: string }): Promise<{ success: boolean }>;
}

export interface Env {
  DB?: D1Like;
  SIGNING_KEY_ID?: string;
  SIGNING_PUBLIC_KEY?: string;
  /** Edge rate limits (Workers Rate Limiting binding). Optional: skipped when not bound. */
  IP_RATE_LIMITER?: RateLimiter;
  TOKEN_RATE_LIMITER?: RateLimiter;
}

/** Returns false when the limiter says the key is over its limit. A missing limiter allows the request. */
async function withinEdgeLimit(limiter: RateLimiter | undefined, key: string): Promise<boolean> {
  if (limiter === undefined || typeof limiter.limit !== "function") return true;
  try {
    const { success } = await limiter.limit({ key });
    return success !== false;
  } catch {
    // The limiter failing must not take the connector down; the D1 limits still apply.
    return true;
  }
}

function storageReady(db: D1Like | undefined): db is D1Like {
  return typeof db?.prepare === "function";
}

function jsonContentType(request: Request): boolean {
  const value = request.headers.get("content-type")?.toLowerCase() ?? "";
  return value.startsWith("application/json");
}

async function readLimited(request: Request): Promise<string | null> {
  const declared = Number(request.headers.get("content-length") ?? "");
  if (Number.isFinite(declared) && declared > MAX_BODY) return null;
  if (!request.body) return "";
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    total += value.byteLength;
    if (total > MAX_BODY) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(merged);
}

const worker = {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (request.method !== "POST" || url.pathname !== MCP_PATH) return notFound();
    if (!jsonContentType(request)) return notFound();
    const ip = clientIp(request);
    if (!(await withinEdgeLimit(env.IP_RATE_LIMITER, `ip:${ip}`))) return tooMany();
    if (!allowInMemory(`ip:${ip}`, IP_MAX)) return tooMany();
    const raw = await readLimited(request);
    if (raw === null) return notFound();
    if (!storageReady(env.DB)) return unavailable();

    const db = sqlFromD1(env.DB);
    if (env.SIGNING_KEY_ID && env.SIGNING_PUBLIC_KEY) pinSigningKey(db, env.SIGNING_KEY_ID, env.SIGNING_PUBLIC_KEY);
    const authorization = request.headers.get("authorization");
    if (authorization === null || authorization === "") return unauthorized();
    const token = parseBearerToken(authorization);
    if (token !== null && !(await withinEdgeLimit(env.TOKEN_RATE_LIMITER, `token:${await sha256Hex(token)}`))) {
      return tooMany();
    }
    if (token === null) {
      await audit(db, "", "auth", "denied");
      return unauthorized();
    }
    const client = await findClientByTokenHash(db, await sha256Hex(token));
    if (client === null || client === "invalid" || client.paused) {
      await audit(db, client !== null && client !== "invalid" ? client.id : "", "auth", "denied");
      return unauthorized();
    }
    if (!(await allowBucket(db, `client:${client.id}`, CLIENT_MAX))) {
      await audit(db, client.id, "auth", "denied");
      return tooMany();
    }

    const rawBody = raw;
    const message = readRpc(rawBody);
    const method = typeof message?.method === "string" ? message.method : "";
    if (message === null || !ALLOWED_RPC_METHODS.has(method)) {
      await audit(db, client.id, "rpc", "rejected");
      return genericRejected(message?.id);
    }
    const toolName = rpcToolName(message);
    if (method === "tools/call" && (toolName === null || !toolsFor(client.access).has(toolName))) {
      await audit(db, client.id, "tools/call", "rejected");
      return genericRejected(message.id);
    }

    const forwarded = new Request(request.url, {
      method: "POST",
      headers: request.headers,
      body: rawBody,
    });
    const response = sealResponse(await createConnectorHandler(db, client).fetch(forwarded));
    const body = sanitizeMcpBody(await response.text(), response.headers.get("content-type"));
    const failed = body.includes('"isError":true') || body.includes('"message":"rejected"');
    if (method === "tools/call" && toolName !== null) await audit(db, client.id, toolName, failed ? "rejected" : "ok");
    else await audit(db, client.id, method, failed ? "rejected" : "ok");
    return new Response(body, { status: response.status, headers: response.headers });
  },
};

export default worker;
