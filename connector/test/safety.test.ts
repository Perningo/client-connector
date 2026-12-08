import assert from "node:assert/strict";
import { readdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import { describe, test } from "node:test";
import { fileURLToPath } from "node:url";

const srcDir = fileURLToPath(new URL("../src/", import.meta.url));

async function source(): Promise<string> {
  const files = (await readdir(srcDir)).filter((name) => name.endsWith(".ts"));
  const chunks = await Promise.all(files.map(async (name) => readFile(join(srcDir, name), "utf8")));
  return chunks.join("\n");
}

describe("worker source", () => {
  test("does not publish updates and does not read an operator key", async () => {
    const text = await source();
    const verifyAt = text.indexOf("verifySignature");
    const insertAt = text.indexOf("INSERT INTO updates");
    assert.ok(verifyAt !== -1 && insertAt !== -1 && verifyAt < insertAt);
    assert.equal(text.includes("pkcs8"), false);
    assert.equal(text.includes("private.key"), false);
    assert.equal(text.includes("operator.key"), false);
    assert.equal(text.includes("CLOUDFLARE_API_TOKEN"), false);
    assert.equal(text.includes("console."), false);
    assert.equal(text.includes("UPDATE audit_log"), false);
    assert.equal(text.includes("DELETE FROM audit_log"), false);
    assert.equal(text.includes("/publish"), false);
  });
});