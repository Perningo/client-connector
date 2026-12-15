import { bearerMatchesHash, normalizeTokenHash, parseBearerToken } from "./auth";

function plain(body: string, status: number, extraHeaders?: Record<string, string>): Response {
  const headers = new Headers(extraHeaders);
  headers.set("content-type", "text/plain; charset=utf-8");
  headers.set("cache-control", "no-store");
  headers.set("x-content-type-options", "nosniff");
  return new Response(body, { status, headers });
}

export function unauthorized(): Response {
  return plain("Unauthorized", 401, {
    "www-authenticate": 'Bearer realm="client-connector-probe"',
  });
}

export function misconfigured(message: string): Response {
  return plain(message, 500);
}

export function notFound(): Response {
  return plain("Not found", 404);
}

export async function authorizeHeader(request: Request, tokenSha256: string | undefined): Promise<Response | null> {
  const token = parseBearerToken(request.headers.get("authorization"));
  if (token === null) return unauthorized();

  const expected = normalizeTokenHash(tokenSha256);
  if (expected === null) return misconfigured("Auth is not configured");

  const matches = await bearerMatchesHash(token, expected);
  if (!matches) return unauthorized();
  return null;
}

export function withNoStore(response: Response): Response {
  const headers = new Headers(response.headers);
  if (!headers.has("cache-control")) headers.set("cache-control", "no-store");
  headers.set("x-content-type-options", "nosniff");
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}
