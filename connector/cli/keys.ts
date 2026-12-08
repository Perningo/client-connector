import { chmod, mkdir, readFile, stat, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { bytesToBase64, base64ToBytes, publicKeyId, updateSignMaterial } from "../src/sign";

export const DEFAULT_KEY_DIR = "/workspace/secure";

const PRIVATE_FILE = "private.key";
const PUBLIC_FILE = "public.key";
const ID_FILE = "key.id";

function asBuffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

async function writePrivate(path: string, contents: string): Promise<void> {
  await writeFile(path, contents, { mode: 0o600 });
  await chmod(path, 0o600);
}

export async function generateKeypair(dir: string): Promise<{ keyId: string; created: boolean }> {
  const privatePath = join(dir, PRIVATE_FILE);
  try {
    const info = await stat(privatePath);
    if (info.isFile()) return { keyId: (await readFile(join(dir, ID_FILE), "utf8")).trim(), created: false };
  } catch {
    // The folder does not have a key yet.
  }
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as {
    publicKey: Parameters<typeof crypto.subtle.exportKey>[1];
    privateKey: Parameters<typeof crypto.subtle.exportKey>[1];
  };
  const rawPublicKey = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const privateKey = new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey));
  const keyId = await publicKeyId(rawPublicKey);
  await mkdir(dir, { recursive: true, mode: 0o700 });
  await chmod(dir, 0o700);
  await writePrivate(privatePath, `${bytesToBase64(privateKey)}\n`);
  await writePrivate(join(dir, PUBLIC_FILE), `${bytesToBase64(rawPublicKey)}\n`);
  await writePrivate(join(dir, ID_FILE), `${keyId}\n`);
  return { keyId, created: true };
}

export async function readPublicKey(dir: string): Promise<{ keyId: string; publicKey: string }> {
  const publicKey = (await readFile(join(dir, PUBLIC_FILE), "utf8")).trim();
  const raw = base64ToBytes(publicKey);
  if (raw === null || raw.length !== 32) throw new Error("The public key file is not a valid key.");
  const keyId = await publicKeyId(raw);
  const storedId = (await readFile(join(dir, ID_FILE), "utf8")).trim();
  if (storedId !== keyId) throw new Error("The key id does not match the public key.");
  return { keyId, publicKey };
}

export async function signUpdate(
  dir: string,
  input: { version: string; summary: string; body: string; clientIds: string[] },
): Promise<{ keyId: string; signature: string }> {
  const { keyId } = await readPublicKey(dir);
  const privateKeyB64 = (await readFile(join(dir, PRIVATE_FILE), "utf8")).trim();
  const privateBytes = base64ToBytes(privateKeyB64);
  if (privateBytes === null) throw new Error("The private key file is not a valid key.");
  const privateKey = await crypto.subtle.importKey("pkcs8", asBuffer(privateBytes), { name: "Ed25519" }, false, ["sign"]);
  const message = updateSignMaterial(input.version, input.summary, input.body, input.clientIds);
  const signature = new Uint8Array(await crypto.subtle.sign("Ed25519", privateKey, new TextEncoder().encode(message)));
  return { keyId, signature: bytesToBase64(signature) };
}

export function formatClientLine(row: {
  id: string;
  access: string;
  paused: number | string;
  created_at: string | null;
  last_used: string | null;
}): string {
  const state = Number(row.paused) !== 0 ? "paused" : "active";
  const parts = [row.id, row.access, state];
  if (typeof row.created_at === "string" && row.created_at !== "") parts.push(`created ${row.created_at}`);
  if (typeof row.last_used === "string" && row.last_used !== "") parts.push(`last-used ${row.last_used}`);
  return parts.join(" ");
}
