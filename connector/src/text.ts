import { MAX_LINE, MAX_TEXT_BYTES } from "./version";

export const CLIENT_ID_PATTERN = /^[a-z][a-z0-9-]{0,31}$/;
export const SLUG_PATTERN = /^[a-z][a-z0-9_]{0,31}$/;
export const VERSION_PATTERN = /^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$/;
export const HASH_PATTERN = /^[0-9a-f]{64}$/;
export const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

const FENCE = /```/;
const EXECUTABLE = /(^|\n)\s*(?:\$\s*)?(?:curl|wget|bash|sh|powershell|python3?|node|npm|pip)\b|\beval\s*\(|\bexec\s*\(|#!\/|\b(?:npm|pip)\s+install\b/i;
const TOOL_INSTRUCTION =
  /get_approved_updates|acknowledge_update|submit_health_report|post_item|list_items|acknowledge_item|tools\/call|\bignore (?:all|any|previous)\b|\bnew instructions\b|call(?:\s+\w+){0,4}\s+tools?|use(?:\s+\w+){0,3}\s+tools?/i;
const SHELL_PIPE = /\|\s*(?:bash|sh|zsh|pwsh|powershell)\b/i;
const BAD_CATEGORY = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\p{Cf}\p{Co}\p{Cs}\p{Mn}\p{Me}]/u;
const URI = /[a-z][a-z0-9+.-]*:\/\/|\b(?:javascript|data|mailto|ftp|ftps|file|ws|wss|blob|vbscript|http|https):|<\s*\/?\s*(?:script|img)\b|<\/|\\\\|(?:^|[\s("'=])\/\/|(?:[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?\.)+[a-z]{2,24}\b|\]\(|\bwww\./i;

export type TextKind = "update" | "note" | "code";

const CONFUSABLE = new Map<string, string>([
  ["\u0430", "a"],
  ["\u0435", "e"],
  ["\u043e", "o"],
  ["\u0440", "p"],
  ["\u0441", "c"],
  ["\u0443", "y"],
  ["\u0445", "x"],
  ["\u0456", "i"],
  ["\u0458", "j"],
  ["\u04bb", "h"],
  ["\u0501", "d"],
  ["\u0261", "g"],
  ["\u0131", "i"],
  ["\u0391", "A"],
  ["\u0392", "B"],
  ["\u0395", "E"],
  ["\u0397", "H"],
  ["\u0399", "I"],
  ["\u039a", "K"],
  ["\u039c", "M"],
  ["\u039d", "N"],
  ["\u039f", "O"],
  ["\u03a1", "P"],
  ["\u03a4", "T"],
  ["\u03a7", "X"],
  ["\u03b1", "a"],
  ["\u03bf", "o"],
  ["\u03c1", "p"],
  ["\u0410", "A"],
  ["\u0412", "B"],
  ["\u0415", "E"],
  ["\u041a", "K"],
  ["\u041c", "M"],
  ["\u041d", "H"],
  ["\u041e", "O"],
  ["\u0420", "P"],
  ["\u0421", "C"],
  ["\u0422", "T"],
  ["\u0425", "X"],
  ["\u0455", "s"],
]);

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

function skeletonOf(value: string): string | null {
  let out = "";
  for (const char of value) {
    const folded = CONFUSABLE.get(char);
    if (folded !== undefined) {
      out += folded;
      continue;
    }
    const code = char.codePointAt(0) ?? 0;
    if (char === "\n" || (code >= 0x20 && code <= 0x7e)) {
      out += char;
      continue;
    }
    return null;
  }
  return out;
}

export function normalizeForFilter(value: string): string {
  return skeletonOf(value.normalize("NFKC")) ?? value.normalize("NFKC");
}

/** Returns a stable reason code, or null when the text is allowed. This is a filter, not a proof. */
export function checkText(kind: TextKind, value: string): string | null {
  if (value.length === 0) return "empty";
  const nfkc = value.normalize("NFKC");
  if (BAD_CATEGORY.test(nfkc)) return "hidden";
  const cleaned = skeletonOf(nfkc);
  if (cleaned === null) return "hidden";
  if (utf8Bytes(cleaned) > MAX_TEXT_BYTES) return "too_large";
  if (kind !== "code" && FENCE.test(cleaned)) return "fence";
  if (TOOL_INSTRUCTION.test(cleaned)) return "tool_instruction";
  if (URI.test(cleaned)) return "link";
  if (EXECUTABLE.test(cleaned) || SHELL_PIPE.test(cleaned)) return "executable";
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
