import { z } from "zod";
import { HASH_PATTERN, VERSION_PATTERN, isSlugList } from "./text";
import type { ClientRecord } from "./types";

export const ERROR_CODES = [
  "routine_failed",
  "connector_needs_sign_in",
  "connector_error",
  "update_apply_failed",
  "approvals_overdue",
  "stop_test_overdue",
  "cleanup_overdue",
] as const;

export const CONNECTOR_STATUSES = ["ok", "needs_sign_in", "error"] as const;

const DATE_PATTERN = /^(?:[0-9]{4})-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])$/;

export interface HealthReport {
  reportVersion: 1;
  weekStart: string;
  weekEnd: string;
  botLabel: string;
  routines: Array<{ id: string; expected: number; successful: number; failed: number }>;
  connectors: Array<{ id: string; status: (typeof CONNECTOR_STATUSES)[number] }>;
  approvalsWaitingOver24h: number;
  errorCodes: Array<(typeof ERROR_CODES)[number]>;
  appliedUpdates: Array<{ version: string; hash: string }>;
  lastMemoryCleanup: string | null;
  lastStopAllTest: string | null;
}

function enumSchema(values: readonly string[]) {
  if (values.length === 0) return z.never();
  const [first, ...rest] = values;
  return z.enum([first!, ...rest]);
}

function isRealDate(value: string): boolean {
  if (!DATE_PATTERN.test(value)) return false;
  const year = Number(value.slice(0, 4));
  const month = Number(value.slice(5, 7));
  const day = Number(value.slice(8, 10));
  const date = new Date(Date.UTC(year, month - 1, day));
  return date.getUTCFullYear() === year && date.getUTCMonth() === month - 1 && date.getUTCDate() === day;
}

const count = z.number().int().min(0).max(10000);
const dateString = z.string().regex(DATE_PATTERN).refine(isRealDate);
const optionalDate = z.union([dateString, z.null()]);

export function healthInputSchema(client: ClientRecord) {
  return z
    .object({
      reportVersion: z.literal(1),
      weekStart: dateString,
      weekEnd: dateString,
      botLabel: enumSchema(client.botLabels),
      routines: z
        .array(
          z
            .object({
              id: enumSchema(client.routineIds),
              expected: count,
              successful: count,
              failed: count,
            })
            .strict(),
        )
        .max(20),
      connectors: z
        .array(
          z
            .object({
              id: enumSchema(client.connectorIds),
              status: z.enum(CONNECTOR_STATUSES),
            })
            .strict(),
        )
        .max(20),
      approvalsWaitingOver24h: count,
      errorCodes: z.array(z.enum(ERROR_CODES)).max(ERROR_CODES.length),
      appliedUpdates: z
        .array(
          z
            .object({
              version: z.string().regex(VERSION_PATTERN),
              hash: z.string().regex(HASH_PATTERN),
            })
            .strict(),
        )
        .max(20),
      lastMemoryCleanup: optionalDate,
      lastStopAllTest: optionalDate,
    })
    .strict();
}

function sameSet(actual: string[], expected: string[]): boolean {
  if (actual.length !== expected.length) return false;
  const seen = new Set(actual);
  if (seen.size !== actual.length) return false;
  return expected.every((id) => seen.has(id));
}

export function parseHealthReport(client: ClientRecord, input: unknown): HealthReport | null {
  if (!isSlugList(client.botLabels) || !isSlugList(client.routineIds) || !isSlugList(client.connectorIds)) {
    return null;
  }
  const parsed = healthInputSchema(client).safeParse(input);
  if (!parsed.success) return null;
  const report = parsed.data;
  if (report.weekEnd < report.weekStart) return null;
  if (!sameSet(report.routines.map((routine) => routine.id), client.routineIds)) return null;
  if (!sameSet(report.connectors.map((connector) => connector.id), client.connectorIds)) return null;
  if (new Set(report.errorCodes).size !== report.errorCodes.length) return null;
  if (JSON.stringify(report).length > 4096) return null;
  return report;
}
