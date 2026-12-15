import { parseBearerToken, sha256Hex } from "./auth";
import { findClientByTokenHash } from "./db";
import { misconfigured, notFound, paused, unauthorized, withNoStore } from "./http";
import { createConnectorHandler } from "./mcp";
import { sqlFromD1, type D1Like } from "./types";
import { MCP_PATH } from "./version";

export interface Env {
  DB?: D1Like;
}

function storageReady(db: D1Like | undefined): db is D1Like {
  return typeof db?.prepare === "function";
}

const worker = {
  async fetch(request: Request, env: Env): Promise<Response> {
    const token = parseBearerToken(request.headers.get("authorization"));
    if (token === null) return unauthorized();
    if (!storageReady(env.DB)) return misconfigured("Storage is not configured");

    const db = sqlFromD1(env.DB);
    const client = await findClientByTokenHash(db, await sha256Hex(token));
    if (client === null) return unauthorized();
    if (client === "invalid") return misconfigured("Client record is not valid");
    if (client.paused) return paused();

    const url = new URL(request.url);
    if (url.pathname !== MCP_PATH) return notFound();

    const response = await createConnectorHandler(db, client).fetch(request);
    return withNoStore(response);
  },
};

export default worker;
