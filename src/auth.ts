const BEARER_PATTERN = /^Bearer ([A-Za-z0-9\-._~+/]+=*)$/i;
const SHA256_HEX_PATTERN = /^[0-9a-f]{64}$/;
const MIN_TOKEN_LENGTH = 32;
const MAX_TOKEN_LENGTH = 256;

export function parseBearerToken(header: string | null): string | null {
  if (header === null) return null;
  const match = BEARER_PATTERN.exec(header);
  const token = match?.[1];
  if (token === undefined) return null;
  if (token.length < MIN_TOKEN_LENGTH || token.length > MAX_TOKEN_LENGTH) return null;
  return token;
}

export function normalizeTokenHash(value: string | undefined): string | null {
  if (typeof value !== "string") return null;
  const normalized = value.trim().toLowerCase();
  if (!SHA256_HEX_PATTERN.test(normalized)) return null;
  return normalized;
}

export async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  const bytes = new Uint8Array(digest);
  let hex = "";
  for (const byte of bytes) {
    hex += byte.toString(16).padStart(2, "0");
  }
  return hex;
}

export function timingSafeEqualHex(actual: string, expected: string): boolean {
  if (actual.length !== expected.length) return false;
  let diff = 0;
  for (let i = 0; i < actual.length; i++) {
    diff |= actual.charCodeAt(i) ^ expected.charCodeAt(i);
  }
  return diff === 0;
}

export async function bearerMatchesHash(token: string, expectedHash: string): Promise<boolean> {
  const actual = await sha256Hex(token);
  return timingSafeEqualHex(actual, expectedHash);
}
