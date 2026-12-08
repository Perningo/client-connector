import { spawn } from "node:child_process";
import { constants } from "node:fs";
import { chmod, mkdir, open, readFile, stat, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";
import { operatorKeyPath } from "./operator-key";
import { bytesToBase64, base64ToBytes, publicKeyId, updateSignMaterial } from "../src/sign";

function tightenWindowsFile(path: string): void {
  if (process.platform !== "win32") return;
  const user = process.env.USERNAME;
  console.warn("Warning: Windows file mode is not a privacy boundary. Keep the key folder private to your user.");
  if (!user) return;
  spawn("icacls", [path, "/inheritance:r", "/grant:r", `${user}:F`], { stdio: "ignore", windowsHide: true });
}

export function defaultKeyDir(): string {
  if (process.platform === "win32") return join(process.env.USERPROFILE || homedir(), "client-connector-keys");
  return "/workspace/secure";
}

const PRIVATE_FILE = "private.key";
const PUBLIC_FILE = "public.key";
const ID_FILE = "key.id";

async function operatorAes(): Promise<Awaited<ReturnType<typeof crypto.subtle.importKey>> | null> {
  try {
    const raw = await readFile(operatorKeyPath());
    if (raw.byteLength < 32) return null;
    const digest = await crypto.subtle.digest("SHA-256", raw);
    return crypto.subtle.importKey("raw", digest, "AES-GCM", false, ["encrypt", "decrypt"]);
  } catch {
    return null;
  }
}

async function sealPrivate(bytes: Uint8Array): Promise<string> {
  const key = await operatorAes();
  if (!key) throw new Error("Run login before keygen so the private key is not stored in plaintext.");
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cipher = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, asBuffer(bytes)));
  const packed = new Uint8Array(iv.length + cipher.length);
  packed.set(iv, 0);
  packed.set(cipher, iv.length);
  return `enc1:${bytesToBase64(packed)}`;
}

async function openPrivate(stored: string): Promise<Uint8Array | null> {
  if (!stored.startsWith("enc1:")) return null;
  const key = await operatorAes();
  if (!key) return null;
  const packed = base64ToBytes(stored.slice(5));
  if (packed === null || packed.length < 13) return null;
  try {
    const plain = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: asBuffer(packed.subarray(0, 12)) },
      key,
      asBuffer(packed.subarray(12)),
    );
    return new Uint8Array(plain);
  } catch {
    return null;
  }
}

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
  await writePrivate(privatePath, `${await sealPrivate(privateKey)}\n`);
  await writePrivate(join(dir, PUBLIC_FILE), `${bytesToBase64(rawPublicKey)}\n`);
  await writePrivate(join(dir, ID_FILE), `${keyId}\n`);
  tightenWindowsFile(dir);
  tightenWindowsFile(privatePath);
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

export async function writeTokenFile(path: string, contents: string): Promise<void> {
  let handle: Awaited<ReturnType<typeof open>>;
  try {
    handle = await open(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
  } catch (error) {
    const code = (error as { code?: string }).code;
    if (code === "EEXIST" || code === "ELOOP") {
      throw new Error("Refusing to write the token because that path already exists.");
    }
    throw error;
  }
  try {
    await handle.writeFile(contents, "utf8");
    await handle.chmod(0o600);
  } finally {
    await handle.close();
  }
}

export async function signUpdate(
  dir: string,
  input: { id: string; version: string; summary: string; body: string; clientIds: string[] },
): Promise<{ keyId: string; signature: string }> {
  const { keyId } = await readPublicKey(dir);
  const privateStored = (await readFile(join(dir, PRIVATE_FILE), "utf8")).trim();
  const privateBytes = await openPrivate(privateStored);
  if (privateBytes === null) throw new Error("The private key file is not a valid key.");
  const privateKey = await crypto.subtle.importKey("pkcs8", asBuffer(privateBytes), { name: "Ed25519" }, false, ["sign"]);
  const message = updateSignMaterial(input.version, input.summary, input.body, input.clientIds, input.id);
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
