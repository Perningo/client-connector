export const CHECK_LABELS = ["manual", "routine"] as const;

export const CHECKS_KEPT = 20;

const STORAGE_KEY = "checks:v1";

export type CheckLabel = (typeof CHECK_LABELS)[number];

export interface CheckRecord {
  timestamp: string;
  tool: "record_check";
  label: CheckLabel;
}

export interface CheckKv {
  get(key: string): Promise<string | null>;
  put(key: string, value: string): Promise<void>;
}

const TIMESTAMP_PATTERN = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

export function isCheckLabel(value: unknown): value is CheckLabel {
  return value === "manual" || value === "routine";
}

function isCheckRecord(value: unknown): value is CheckRecord {
  if (typeof value !== "object" || value === null) return false;
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record);
  if (keys.length !== 3) return false;
  return (
    typeof record.timestamp === "string" &&
    TIMESTAMP_PATTERN.test(record.timestamp) &&
    record.tool === "record_check" &&
    isCheckLabel(record.label)
  );
}

export async function readChecks(store: CheckKv): Promise<CheckRecord[]> {
  const raw = await store.get(STORAGE_KEY);
  if (raw === null || raw === "") return [];
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return [];
  }
  if (!Array.isArray(parsed)) return [];
  return parsed.filter(isCheckRecord).slice(0, CHECKS_KEPT);
}

export async function recordCheck(store: CheckKv, label: CheckLabel, at: Date = new Date()): Promise<CheckRecord> {
  if (!isCheckLabel(label)) {
    throw new Error("invalid label");
  }
  const record: CheckRecord = {
    timestamp: at.toISOString(),
    tool: "record_check",
    label,
  };
  // One KV key holds the newest checks. Two writes at the same moment can drop one.
  // A scheduled check and a manual check are unlikely to land in the same instant.
  const existing = await readChecks(store);
  const next = [record, ...existing].slice(0, CHECKS_KEPT);
  await store.put(STORAGE_KEY, JSON.stringify(next));
  return record;
}

export async function listChecks(store: CheckKv): Promise<CheckRecord[]> {
  const checks = await readChecks(store);
  return checks.slice(0, CHECKS_KEPT);
}
