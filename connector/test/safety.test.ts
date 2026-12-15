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
    assert.equal(text.includes("INSERT INTO updates"), false);
    assert.equal(text.includes("operator.key"), false);
    assert.equal(text.includes("CLOUDFLARE_API_TOKEN"), false);
    assert.equal(text.includes("console."), false);
  });
});