import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { parseHealthReport } from "../src/health";
import type { ClientRecord } from "../src/types";

const client: ClientRecord = {
  id: "chief",
  access: "both",
  paused: false,
  botLabels: ["chief"],
  routineIds: ["weekly_update"],
  connectorIds: ["gmail"],
};

function report(overrides: Record<string, unknown> = {}) {
  return {
    reportVersion: 1,
    weekStart: "2026-12-01",
    weekEnd: "2026-12-07",
    botLabel: "chief",
    routines: [{ id: "weekly_update", expected: 1, successful: 1, failed: 0 }],
    connectors: [{ id: "gmail", status: "ok" }],
    approvalsWaitingOver24h: 0,
    errorCodes: [],
    appliedUpdates: [{ version: "1.0.0", hash: "ab".repeat(32) }],
    lastMemoryCleanup: "2026-12-01",
    lastStopAllTest: null,
    ...overrides,
  };
}

describe("health reports", () => {
  test("accepts the fixed report", () => {
    const parsed = parseHealthReport(client, report());
    assert.equal(parsed?.botLabel, "chief");
    assert.equal(parsed?.lastStopAllTest, null);
  });

  test("rejects free text, names, and fields outside the schema", () => {
    assert.equal(parseHealthReport(client, report({ note: "the customer wrote this" })), null);
    assert.equal(parseHealthReport(client, report({ botLabel: "Jane Doe" })), null);
    assert.equal(parseHealthReport(client, report({ subject: "invoice" })), null);
    assert.equal(parseHealthReport(client, report({ errorCodes: ["mailbox_full"] })), null);
    assert.equal(parseHealthReport(client, report({ routines: [] })), null);
    assert.equal(parseHealthReport(client, report({ weekEnd: "2026-11-01" })), null);
    assert.equal(parseHealthReport(client, report({ approvalsWaitingOver24h: -1 })), null);
    assert.equal(parseHealthReport(client, report({ appliedUpdates: [{ version: "today", hash: "zz" }] })), null);
  });
});
