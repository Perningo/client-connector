import { audit } from "./audit";
import { parseBearerToken, sha256Hex } from "./auth";
import { findClientByTokenHash } from "./db";
import { ALLOWED_RPC_METHODS, readRpc, rpcToolName, toolsFor } from "./gate";
import { genericRejected, notFound, sealResponse, sanitizeMcpBody, tooMany, unauthorized, unavailable } from "./http";
import { allowBucket, clientIp, CLIENT_MAX, IP_MAX } from "./limit";
import { createConnectorHandler } from "./mcp";
import { sqlFromD1, type D1Like } from "./types";
import { MCP_PATH } from "./version";

export interface Env {
  DB?: D1Like;
}

function storageReady(db: D1Like | undefined): db is D1Like {
  return typeof db?.prepare === "function";
}

function jsonContentType(request: Request): boolean {
  const value = request.headers.get("content-type")?.toLowerCase() ?? "";
  return value.startsWith("application/json");
}

const worker = {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (request.method !== "POST" || url.pathname !== MCP_PATH) return notFound();
    if (!jsonContentType(request)) return notFound();
    if (!storageReady(env.DB)) return unavailable();

    const db = sqlFromD1(env.DB);
    const ip = clientIp(request);
    if (!(await allowBucket(db, `ip:${ip}`, IP_MAX))) return tooMany();

    const token = parseBearerToken(request.headers.get("authorization"));
    if (token === null) {
      await audit(db, "", "auth", "denied");
      return unauthorized();
    }
    const client = await findClientByTokenHash(db, await sha256Hex(token));
    if (client === null || client === "invalid" || client.paused) {
      await audit(db, client !== null && client !== "invalid" ? client.id : "", "auth", "denied");
      return unauthorized();
    }
    if (!(await allowBucket(db, `client:${client.id}`, CLIENT_MAX))) return tooMany();

    const raw = await request.text();
    const message = readRpc(raw);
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
      body: raw,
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
