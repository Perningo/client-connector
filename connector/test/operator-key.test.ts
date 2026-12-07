import assert from "node:assert/strict";
import { mkdtemp, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, test } from "node:test";
import { ensureOperatorKey, requireOperatorKey } from "../cli/operator-key";

const directory = await mkdtemp(join(tmpdir(), "client-connector-key-"));
process.env.CLIENT_CONNECTOR_OPERATOR_KEY_FILE = join(directory, "operator.key");

after(async () => {
  delete process.env.CLIENT_CONNECTOR_OPERATOR_KEY_FILE;
  await rm(directory, { recursive: true, force: true });
});

describe("operator key", () => {
  test("admin commands refuse to run until login creates a private local key", async () => {
    await assert.rejects(() => requireOperatorKey(), /login/);
    const created = await ensureOperatorKey();
    assert.equal(created.created, true);
    const info = await stat(created.path);
    assert.equal(info.mode & 0o077, 0);
    await requireOperatorKey();
    const again = await ensureOperatorKey();
    assert.equal(again.created, false);
  });
});