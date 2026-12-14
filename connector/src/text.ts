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
const CODE_EXEC = /\beval\s*\(|\bexec\s*\(|#!\/|\b(?:npm|pip)\s+install\b|\b(?:curl|wget)\b/i;
const SHELL_PIPE = /\|\s*(?:bash|sh|zsh|pwsh|powershell)\b/i;
const BAD_CATEGORY = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\p{Cf}\p{Co}\p{Cs}]/u;
const URI = /[a-z][a-z0-9+.-]*:\/\/|\b(?:javascript|data|mailto|ftp|ftps|file|ws|wss|blob|vbscript|http|https):|<\s*\/?\s*(?:script|img)\b|<\/|\\\\|(?:^|[\s("'=])\/\/|\]\(|\bwww\./i;

// Marks that hide or reorder text, or split a word without being visible.
const HIDDEN_MARKS = /[\u034F\u061C\u115F\u1160\u17B4\u17B5\u180B-\u180F\u200B-\u200F\u2028-\u202F\u2060-\u206F\u3164\uFE00-\uFE0F\uFEFF\uFFA0\u{1BCA0}-\u{1BCA3}\u{1D173}-\u{1D17A}\u{E0000}-\u{E0FFF}]/u;
// Invisible "letters" and blanks.
const INVISIBLE_LETTER = /[\u2800\u{E0000}-\u{E007F}]/u;
// Default ignorable and unassigned characters are not normal text.
const NOT_TEXT = /[\p{Cn}\p{Default_Ignorable_Code_Point}]/u;

const WEB_TLD = new Set("com net org edu gov mil int io ai dev app co me info biz xyz site online tech cloud link live shop store club top icu vip pro page news blog wiki tv cc ly gg gl sh to fm am pm ws la uk de ch at fr it es nl be se no dk fi pl cz ru ua jp cn kr in br au nz ca us eu example test localhost onion".split(" "));
const DOMAIN = /\b(?:[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?\.)+([a-z]{2,24})\b(\/)?/gi;

function hasBareDomain(value: string): boolean {
  for (const match of value.matchAll(DOMAIN)) {
    const tld = (match[1] ?? "").toLowerCase();
    if (WEB_TLD.has(tld) || match[2] === "/") return true;
  }
  return false;
}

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
    if (char === "\n") {
      out += char;
      continue;
    }
    if (INVISIBLE_LETTER.test(char) || NOT_TEXT.test(char)) return null;
    if (/[\p{L}\p{M}\p{N}\p{P}\p{S}\p{Zs}]/u.test(char)) {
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
  if (BAD_CATEGORY.test(nfkc) || HIDDEN_MARKS.test(nfkc)) return "hidden";
  const cleaned = skeletonOf(nfkc);
  if (cleaned === null) return "hidden";
  if (utf8Bytes(cleaned) > MAX_TEXT_BYTES) return "too_large";
  if (kind !== "code" && FENCE.test(cleaned)) return "fence";
  if (TOOL_INSTRUCTION.test(cleaned)) return "tool_instruction";
  if (URI.test(cleaned) || hasBareDomain(cleaned)) return "link";
  if ((kind !== "code" && EXECUTABLE.test(cleaned)) || SHELL_PIPE.test(cleaned) || (kind === "code" && CODE_EXEC.test(cleaned))) return "executable";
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
