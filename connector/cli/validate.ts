import { sha256Hex } from "../src/auth";
import {
  CLIENT_ID_PATTERN,
  SLUG_PATTERN,
  VERSION_PATTERN,
  checkLine,
  checkText,
  isSlugList,
  normalizeNewlines,
  updateHashMaterial,
} from "../src/text";

export type Access = "updates" | "mailbox" | "both";

export function parseAccess(value: string | undefined): Access {
  if (value === "updates" || value === "mailbox" || value === "both") return value;
  throw new Error("Set --access to updates, mailbox, or both.");
}

export function requireSlug(value: string | undefined, label: string): string {
  if (value === undefined || !SLUG_PATTERN.test(value)) {
    throw new Error(`${label} must be a short lowercase slug.`);
  }
  return value;
}

export function requireClientId(value: string | undefined): string {
  if (value === undefined || !CLIENT_ID_PATTERN.test(value)) {
    throw new Error("Client id must be a short lowercase slug.");
  }
  return value;
}

export function requireSlugList(values: string[], label: string): string[] {
  if (!isSlugList(values)) throw new Error(`${label} must be unique lowercase slugs, at most 20.`);
  return values;
}

export async function prepareUpdate(input: { version: string; summary: string; body: string }): Promise<{
  version: string;
  summary: string;
  body: string;
  hash: string;
}> {
  if (!VERSION_PATTERN.test(input.version)) throw new Error("Version must look like 1.2.3.");
  const summary = normalizeNewlines(input.summary);
  const body = normalizeNewlines(input.body);
  const summaryReason = checkLine("update", summary);
  if (summaryReason !== null) throw new Error(`Summary was rejected (${summaryReason}).`);
  const bodyReason = checkText("update", body);
  if (bodyReason !== null) throw new Error(`Body was rejected (${bodyReason}).`);
  const material = updateHashMaterial(input.version, summary, body);
  if (new TextEncoder().encode(material).byteLength > 4096) throw new Error("Body was rejected (too_large).");
  return { version: input.version, summary, body, hash: await sha256Hex(material) };
}
