import { MAX_LINE, MAX_TEXT_BYTES } from "./version";

export const CLIENT_ID_PATTERN = /^[a-z][a-z0-9-]{0,31}$/;
export const SLUG_PATTERN = /^[a-z][a-z0-9_]{0,31}$/;
export const VERSION_PATTERN = /^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$/;
export const HASH_PATTERN = /^[0-9a-f]{64}$/;
export const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

const SNEAKY = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/;
const LINK = /https?:\/\/|www\.\w|\]\(/i;
const FENCE = /```/;
const EXECUTABLE = /(^|\n)\s*(?:\$\s*)?(?:curl|wget|bash|sh|powershell|python3?|node|npm|pip)\b|\beval\s*\(|\bexec\s*\(|#!\/|\b(?:npm|pip)\s+install\b/i;
const TOOL_INSTRUCTION =
  /get_approved_updates|acknowledge_update|submit_health_report|post_item|list_items|acknowledge_item|tools\/call|ignore previous|call(?:\s+\w+){0,4}\s+tools?|use(?:\s+\w+){0,3}\s+tools?/i;

export type TextKind = "update" | "note" | "code";

export function utf8Bytes(value: string): number {
  return new TextEncoder().encode(value).byteLength;
}

export function updateHashMaterial(version: string, summary: string, body: string): string {
  return `${version}\n${summary}\n${body}`;
}

export function itemHashMaterial(type: string, to: string, title: string, body: string): string {
  return `${type}\n${to}\n${title}\n${body}`;
}

export function normalizeNewlines(value: string): string {
  return value.replaceAll("\r\n", "\n").replaceAll("\r", "\n");
}

const HIDDEN = /[\u00AD\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF\u180E]/u;
const TAGS = /[\u{E0000}-\u{E007F}]/u;
const OVERRIDE = /\b(?:system|developer)\s*:|\bnew instructions\b|\bignore (?:all|any|previous)\b/i;
const SHELL_PIPE = /\|\s*(?:bash|sh|zsh|pwsh|powershell)\b/i;

export function normalizeForFilter(value: string): string {
  return value.normalize("NFKC").replace(HIDDEN, "").replace(TAGS, "");
}

/** Returns a stable reason code, or null when the text is allowed. This is a filter, not a proof. */
export function checkText(kind: TextKind, value: string): string | null {
  if (value.length === 0) return "empty";
  const nfkc = value.normalize("NFKC");
  if (SNEAKY.test(nfkc) || HIDDEN.test(nfkc) || TAGS.test(nfkc)) return "hidden";
  const cleaned = normalizeForFilter(value);
  if (utf8Bytes(cleaned) > MAX_TEXT_BYTES) return "too_large";
  if (kind !== "code" && FENCE.test(cleaned)) return "fence";
  if (OVERRIDE.test(cleaned) || TOOL_INSTRUCTION.test(cleaned)) return "tool_instruction";
  if (LINK.test(cleaned) || EXECUTABLE.test(cleaned) || SHELL_PIPE.test(cleaned)) {
    return LINK.test(cleaned) ? "link" : "executable";
  }
  return null;
}

export function checkLine(kind: TextKind, value: string): string | null {
  if (value.includes("\n")) return "newline";
  if (value.length > MAX_LINE) return "too_large";
  return checkText(kind, value);
}

export function checkHashMaterial(material: string): string | null {
  if (utf8Bytes(material) > MAX_TEXT_BYTES) return "too_large";
  return null;
}

export function isSlugList(values: string[], max = 20): boolean {
  if (values.length > max) return false;
  const seen = new Set<string>();
  for (const value of values) {
    if (!SLUG_PATTERN.test(value) || seen.has(value)) return false;
    seen.add(value);
  }
  return true;
}
