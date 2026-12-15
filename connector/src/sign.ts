const P = (1n << 255n) - 19n;
const L = (1n << 252n) + 27742317777372353535851937790883648493n;

export function updateSequence(version: string): number {
  const parts = version.split(".");
  if (parts.length !== 3) return -1;
  const numbers = parts.map((part) => Number(part));
  if (numbers.some((n) => !Number.isInteger(n) || n < 0)) return -1;
  return numbers[0]! * 1_000_000 + numbers[1]! * 1_000 + numbers[2]!;
}

export function updateSignMaterial(
  version: string,
  summary: string,
  body: string,
  clientIds: readonly string[],
  id: string,
): string {
  const targets = [...clientIds].sort().join(",");
  return `client-connector-update-v2\n${id}\n${updateSequence(version)}\n${version}\n${summary}\n${body}\n${targets}`;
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
  return hexOf(new Uint8Array(digest));
}

function hexOf(bytes: Uint8Array): string {
  let hex = "";
  for (const byte of bytes) hex += byte.toString(16).padStart(2, "0");
  return hex;
}

function leInt(bytes: Uint8Array): bigint {
  let n = 0n;
  for (let i = 0; i < bytes.length; i++) n |= BigInt(bytes[i]!) << (8n * BigInt(i));
  return n;
}

const SMALL_ORDER_HEX = [
  "0100000000000000000000000000000000000000000000000000000000000000",
  "0000000000000000000000000000000000000000000000000000000000000000",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
];

function yCoordinate(bytes: Uint8Array): bigint {
  return leInt(bytes) & ((1n << 255n) - 1n);
}

const SMALL_ORDER_Y = new Set(
  SMALL_ORDER_HEX.map((hex) => {
    const bytes = new Uint8Array(32);
    for (let i = 0; i < 32; i++) bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    return yCoordinate(bytes);
  }).filter((y) => y < P),
);

export function isRejectedEd25519Point(bytes: Uint8Array): boolean {
  if (bytes.length !== 32) return true;
  const y = yCoordinate(bytes);
  if (y >= P) return true;
  return SMALL_ORDER_Y.has(y);
}

function isRejectedScalar(bytes: Uint8Array): boolean {
  if (bytes.length !== 32) return true;
  const s = leInt(bytes);
  return s === 0n || s >= L;
}

export async function verifySignature(publicKeyB64: string, signatureB64: string, message: string): Promise<boolean> {
  const rawPublicKey = base64ToBytes(publicKeyB64);
  const signature = base64ToBytes(signatureB64);
  if (rawPublicKey === null || rawPublicKey.length !== 32 || signature === null || signature.length !== 64) return false;
  if (isRejectedEd25519Point(rawPublicKey) || isRejectedEd25519Point(signature.subarray(0, 32))) return false;
  if (isRejectedScalar(signature.subarray(32))) return false;
  try {
    const key = await crypto.subtle.importKey("raw", asBuffer(rawPublicKey), { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify("Ed25519", key, asBuffer(signature), new TextEncoder().encode(message));
  } catch {
    return false;
  }
}
