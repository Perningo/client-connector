export function updateSignMaterial(version: string, summary: string, body: string, clientIds: readonly string[]): string {
  const targets = [...clientIds].sort().join(",");
  return `client-connector-update-v1\n${version}\n${summary}\n${body}\n${targets}`;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

export function base64ToBytes(value: string): Uint8Array | null {
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(value) || value.length > 512) return null;
  try {
    const binary = atob(value);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
  } catch {
    return null;
  }
}

function asBuffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

export async function publicKeyId(rawPublicKey: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", asBuffer(rawPublicKey));
  return sha256HexFromBuffer(new Uint8Array(digest));
}

function sha256HexFromBuffer(bytes: Uint8Array): string {
  let hex = "";
  for (const byte of bytes) hex += byte.toString(16).padStart(2, "0");
  return hex;
}

const SMALL_ORDER = new Set([
  "0100000000000000000000000000000000000000000000000000000000000000",
  "0000000000000000000000000000000000000000000000000000000000000000",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
]);

function hexOf(bytes: Uint8Array): string {
  let hex = "";
  for (const byte of bytes) hex += byte.toString(16).padStart(2, "0");
  return hex;
}

export function isSmallOrderPoint(bytes: Uint8Array): boolean {
  if (bytes.length !== 32) return true;
  return SMALL_ORDER.has(hexOf(bytes));
}

export async function verifySignature(publicKeyB64: string, signatureB64: string, message: string): Promise<boolean> {
  const rawPublicKey = base64ToBytes(publicKeyB64);
  const signature = base64ToBytes(signatureB64);
  if (rawPublicKey === null || rawPublicKey.length !== 32 || signature === null || signature.length !== 64) return false;
  if (isSmallOrderPoint(rawPublicKey) || isSmallOrderPoint(signature.subarray(0, 32))) return false;
  const s = signature.subarray(32);
  if (s.every((byte) => byte === 0)) return false;
  try {
    const key = await crypto.subtle.importKey("raw", asBuffer(rawPublicKey), { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify("Ed25519", key, asBuffer(signature), new TextEncoder().encode(message));
  } catch {
    return false;
  }
}
