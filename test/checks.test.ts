import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { CHECKS_KEPT, listChecks, readChecks, recordCheck, type CheckKv } from "../src/checks";

function memoryKv(initial?: string): CheckKv & { raw(): string | undefined } {
  const data = new Map<string, string>();
  if (initial !== undefined) data.set("checks:v1", initial);
  return {
    async get(key) {
      return data.get(key) ?? null;
    },
    async put(key, value) {
      data.set(key, value);
    },
    raw() {
      return data.get("checks:v1");
    },
  };
}

describe("checks", () => {
  test("stores newest first and keeps the label and tool", async () => {
    const store = memoryKv();
    await recordCheck(store, "manual", new Date("2026-12-07T00:00:00.000Z"));
    await recordCheck(store, "routine", new Date("2026-12-07T01:00:00.000Z"));
    assert.deepEqual(await listChecks(store), [
      { timestamp: "2026-12-07T01:00:00.000Z", tool: "record_check", label: "routine" },
      { timestamp: "2026-12-07T00:00:00.000Z", tool: "record_check", label: "manual" },
    ]);
  });

  test("returns only the newest 20 records", async () => {
    const store = memoryKv();
    for (let i = 0; i < CHECKS_KEPT + 5; i++) {
      const label = i % 2 === 0 ? "manual" : "routine";
      await recordCheck(store, label, new Date(Date.UTC(2026, 0, 1, 0, 0, i)));
    }
    const checks = await listChecks(store);
    assert.equal(checks.length, CHECKS_KEPT);
    assert.equal(checks[0]?.timestamp, "2026-01-01T00:00:24.000Z");
    assert.equal(checks[19]?.timestamp, "2026-01-01T00:00:05.000Z");
  });

  test("drops stored rows that are not strict check records", async () => {
    const store = memoryKv(
      JSON.stringify([
        { timestamp: "2026-12-07T00:00:00.000Z", tool: "record_check", label: "manual" },
        { timestamp: "2026-12-07T00:00:00.000Z", tool: "record_check", label: "manual", note: "free text" },
        { timestamp: "yesterday", tool: "record_check", label: "routine" },
        { timestamp: "2026-12-07T00:00:00.000Z", tool: "ping", label: "manual" },
        { timestamp: "2026-12-07T00:00:00.000Z", tool: "record_check", label: "other" },
      ]),
    );
    assert.deepEqual(await readChecks(store), [
      { timestamp: "2026-12-07T00:00:00.000Z", tool: "record_check", label: "manual" },
    ]);
  });

  test("treats corrupt storage as empty", async () => {
    assert.deepEqual(await readChecks(memoryKv("not-json")), []);
    assert.deepEqual(await readChecks(memoryKv(JSON.stringify({ checks: [] }))), []);
  });
});
