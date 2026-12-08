const SECURITY_HEADERS: Record<string, string> = {
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "no-referrer",
  "content-security-policy": "default-src 'none'",
  "permissions-policy": "camera=(), microphone=(), geolocation=()",
  "strict-transport-security": "max-age=31536000; includeSubDomains",
};

const CORS_HEADERS = [
  "access-control-allow-origin",
  "access-control-allow-credentials",
  "access-control-allow-headers",
  "access-control-allow-methods",
  "access-control-expose-headers",
  "access-control-max-age",
];

export function applySecurityHeaders(headers: Headers): void {
  for (const [name, value] of Object.entries(SECURITY_HEADERS)) headers.set(name, value);
  for (const name of CORS_HEADERS) headers.delete(name);
}

function plain(body: string, status: number, extra?: Record<string, string>): Response {
  const headers = new Headers(extra);
  headers.set("content-type", "text/plain; charset=utf-8");
  applySecurityHeaders(headers);
  return new Response(body, { status, headers });
}

export function unauthorized(): Response {
  return plain("Unauthorized", 401, { "www-authenticate": 'Bearer realm="client-connector"' });
}

export function unavailable(): Response {
  return plain("Unavailable", 503);
}

export function tooMany(): Response {
  return plain("Too many requests", 429, { "retry-after": "60" });
}

export function notFound(): Response {
  return plain("Not found", 404);
}

export function sealResponse(response: Response): Response {
  const headers = new Headers(response.headers);
  applySecurityHeaders(headers);
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

function safeRpcId(id: unknown): string | number | null {
  if (typeof id === "number" && Number.isSafeInteger(id)) return id;
  if (typeof id === "string" && id.length <= 64 && !id.includes("\n") && !id.includes("\r")) return id;
  return null;
}

export function genericRejected(id: unknown): Response {
  const body = JSON.stringify({ jsonrpc: "2.0", id: safeRpcId(id), error: { code: -32600, message: "rejected" } });
  const headers = new Headers({ "content-type": "application/json; charset=utf-8" });
  applySecurityHeaders(headers);
  return new Response(body, { status: 200, headers });
}

function genericPayload(value: unknown): unknown {
  if (typeof value !== "object" || value === null) return value;
  const record = value as Record<string, unknown>;
  if (record.error && typeof record.error === "object") {
    const id = "id" in record ? safeRpcId(record.id) : null;
    return { jsonrpc: "2.0", id, error: { code: -32600, message: "rejected" } };
  }
  const result = record.result;
  if (typeof result === "object" && result !== null && (result as { isError?: boolean }).isError === true) {
    return {
      ...record,
      result: {
        content: [{ type: "text", text: '{"ok":false,"error":"rejected"}' }],
        isError: true,
      },
    };
  }
  return value;
}

export function sanitizeMcpBody(text: string, contentType: string | null): string {
  const trimmed = text.trim();
  if (trimmed.startsWith("{")) {
    try {
      return JSON.stringify(genericPayload(JSON.parse(trimmed)));
    } catch {
      return trimmed;
    }
  }
  if (contentType?.includes("text/event-stream") || trimmed.includes("data:")) {
    return text
      .split("\n")
      .map((line) => {
        if (!line.startsWith("data:")) return line;
        const raw = line.slice(5).trim();
        try {
          return `data: ${JSON.stringify(genericPayload(JSON.parse(raw)))}`;
        } catch {
          return "data: {\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32600,\"message\":\"rejected\"}}";
        }
      })
      .join("\n");
  }
  return text;
}
