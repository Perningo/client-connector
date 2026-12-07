function plain(body: string, status: number, extra?: Record<string, string>): Response {
  const headers = new Headers(extra);
  headers.set("content-type", "text/plain; charset=utf-8");
  headers.set("cache-control", "no-store");
  headers.set("x-content-type-options", "nosniff");
  return new Response(body, { status, headers });
}

export function unauthorized(): Response {
  return plain("Unauthorized", 401, { "www-authenticate": 'Bearer realm="client-connector"' });
}

export function paused(): Response {
  return plain("Paused", 403);
}

export function misconfigured(message: string): Response {
  return plain(message, 500);
}

export function notFound(): Response {
  return plain("Not found", 404);
}

export function withNoStore(response: Response): Response {
  const headers = new Headers(response.headers);
  if (!headers.has("cache-control")) headers.set("cache-control", "no-store");
  headers.set("x-content-type-options", "nosniff");
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}
