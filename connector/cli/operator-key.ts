import { randomBytes } from "node:crypto";
import { chmod, mkdir, stat, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join } from "node:path";

export function operatorKeyPath(): string {
  const override = process.env.CLIENT_CONNECTOR_OPERATOR_KEY_FILE;
  if (override !== undefined && override !== "") return override;
  return join(homedir(), ".config", "client-connector", "operator.key");
}

async function keyIsPrivate(path: string): Promise<boolean> {
  try {
    const info = await stat(path);
    if (!info.isFile() || info.size < 32) return false;
    if (process.platform !== "win32" && (info.mode & 0o077) !== 0) return false;
    return true;
  } catch {
    return false;
  }
}

export async function ensureOperatorKey(): Promise<{ path: string; created: boolean }> {
  const path = operatorKeyPath();
  if (await keyIsPrivate(path)) return { path, created: false };
  await mkdir(dirname(path), { recursive: true, mode: 0o700 });
  await writeFile(path, `${randomBytes(32).toString("base64url")}\n`, { mode: 0o600 });
  await chmod(path, 0o600);
  return { path, created: true };
}

export async function requireOperatorKey(): Promise<void> {
  if (await keyIsPrivate(operatorKeyPath())) return;
  throw new Error("Run `npm run connector -- login` on this computer first. The operator key stays local.");
}
