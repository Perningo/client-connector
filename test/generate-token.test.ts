import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { describe, test } from "node:test";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";

const execFileAsync = promisify(execFile);

describe("generate-token", () => {
  test("prints a random token and the matching sha256 hex", async () => {
    const script = fileURLToPath(new URL("../scripts/generate-token.mjs", import.meta.url));
    const { stdout } = await execFileAsync(process.execPath, [script], { encoding: "utf8" });

    const token = /^TOKEN=(.+)$/m.exec(stdout)?.[1];
    const hash = /^TOKEN_SHA256=(.+)$/m.exec(stdout)?.[1];
    assert.equal(typeof token, "string");
    assert.match(token ?? "", /^[A-Za-z0-9_-]{43}$/);
    assert.equal(hash, createHash("sha256").update(token ?? "").digest("hex"));
    assert.equal(stdout.includes("Do not commit"), true);
  });
});
