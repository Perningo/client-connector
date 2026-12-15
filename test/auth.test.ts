import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { describe, test } from "node:test";
import { bearerMatchesHash, normalizeTokenHash, parseBearerToken, sha256Hex, timingSafeEqualHex } from "../src/auth";

const TOKEN = "local-test-token-not-a-secret-0123456789";

describe("parseBearerToken", () => {
  test("accepts a bearer token", () => {
    assert.equal(parseBearerToken(`Bearer ${TOKEN}`), TOKEN);
  });

  test("accepts a lowercase scheme", () => {
    assert.equal(parseBearerToken(`bearer ${TOKEN}`), TOKEN);
  });

  test("rejects missing, empty, and non-bearer headers", () => {
    assert.equal(parseBearerToken(null), null);
    assert.equal(parseBearerToken(""), null);
    assert.equal(parseBearerToken("Bearer"), null);
    assert.equal(parseBearerToken(`Basic ${TOKEN}`), null);
    assert.equal(parseBearerToken(`Token ${TOKEN}`), null);
    assert.equal(parseBearerToken(`Bearer ${TOKEN} extra`), null);
    assert.equal(parseBearerToken(`Bearer  ${TOKEN}`), null);
  });

  test("rejects short tokens and tokens with spaces", () => {
    assert.equal(parseBearerToken("Bearer short-token"), null);
    assert.equal(parseBearerToken("Bearer this token has spaces and is long enough"), null);
  });
});

describe("token hash", () => {
  test("matches node crypto SHA-256 of the raw token", async () => {
    const expected = createHash("sha256").update(TOKEN).digest("hex");
    assert.equal(await sha256Hex(TOKEN), expected);
  });

  test("normalizes a hash with whitespace and uppercase hex", () => {
    const hash = "AB".repeat(32);
    assert.equal(normalizeTokenHash(`  ${hash}\n`), hash.toLowerCase());
  });

  test("rejects a missing or malformed hash", () => {
    assert.equal(normalizeTokenHash(undefined), null);
    assert.equal(normalizeTokenHash(""), null);
    assert.equal(normalizeTokenHash("replace-with-the-sha256-hex-from-npm-run-generate-token"), null);
    assert.equal(normalizeTokenHash("ab".repeat(31)), null);
  });

  test("compares equal hashes and rejects a one-character change", async () => {
    const hash = await sha256Hex(TOKEN);
    assert.equal(timingSafeEqualHex(hash, hash), true);
    const flipped = hash.slice(0, -1) + (hash.endsWith("a") ? "b" : "a");
    assert.equal(timingSafeEqualHex(hash, flipped), false);
    assert.equal(timingSafeEqualHex(hash, hash.slice(0, -1)), false);
    assert.equal(await bearerMatchesHash(TOKEN, hash), true);
    assert.equal(await bearerMatchesHash(`${TOKEN}x`, hash), false);
  });
});
