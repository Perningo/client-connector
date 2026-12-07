import { authorizeHeader, misconfigured, notFound, withNoStore } from "./http";
import { createProbeHandler } from "./mcp";
import { MCP_PATH } from "./version";
import type { CheckKv } from "./checks";

export interface Env {
  TOKEN_SHA256?: string;
  CHECKS?: CheckKv;
}

function storageReady(store: CheckKv | undefined): store is CheckKv {
  return typeof store?.get === "function" && typeof store?.put === "function";
}

const worker = {
  async fetch(request: Request, env: Env): Promise<Response> {
    const denied = await authorizeHeader(request, env.TOKEN_SHA256);
    if (denied) return denied;

    if (!storageReady(env.CHECKS)) return misconfigured("Check storage is not configured");

    const url = new URL(request.url);
    if (url.pathname !== MCP_PATH) return notFound();

    const handler = createProbeHandler(env.CHECKS);
    const response = await handler.fetch(request);
    return withNoStore(response);
  },
};

export default worker;
