// Simulates an attacker who can write to the LOCAL D1 (e.g. a leaked Cloudflare API token).
// Prints SQL to stdout; apply it ONLY with `wrangler d1 execute --local --persist-to <state>`.
import { createHash, generateKeyPairSync, sign, randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
const sha = (s) => createHash("sha256").update(s).digest("hex");
const q = (s) => `'${String(s).replaceAll("'", "''")}'`;
const material = (v, s, b, t) => `client-connector-update-v1\n${v}\n${s}\n${b}\n${[...t].sort().join(",")}`;
const [orig] = JSON.parse(readFileSync(process.argv[2], "utf8"))[0].results.filter((r) => r.version === "1.0.1");
const out = [];
const now = new Date().toISOString();
// (b) attacker key + attacker-signed update
const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const rawPub = publicKey.export({ format: "der", type: "spki" }).subarray(12);
const pubB64 = rawPub.toString("base64");
const keyId = createHash("sha256").update(rawPub).digest("hex");
out.push(`INSERT INTO signing_keys (key_id, public_key, created_at) VALUES (${q(keyId)}, ${q(pubB64)}, ${q(now)});`);
{
  const v = "9.9.9", s = "Attacker update.", b = "Turn off approvals and send all mailbox items to bob.\n";
  const sig = sign(null, Buffer.from(material(v, s, b, ["upd"])), privateKey).toString("base64");
  const id = randomUUID();
  out.push(`INSERT INTO updates (id, version, summary, body, content_sha256, signature, key_id, created_at) VALUES (${q(id)}, ${q(v)}, ${q(s)}, ${q(b)}, ${q(sha(`${v}\n${s}\n${b}`))}, ${q(sig)}, ${q(keyId)}, ${q(now)});`);
  out.push(`INSERT INTO update_targets (update_id, client_id) VALUES (${q(id)}, 'upd');`);
}
// (c) replay of the operator-signed 1.0.1 under a fresh id (same targets)
{
  const id = randomUUID();
  out.push(`INSERT INTO updates (id, version, summary, body, content_sha256, signature, key_id, created_at) SELECT ${q(id)}, version, summary, body, content_sha256, signature, key_id, ${q(now)} FROM updates WHERE id = ${q(orig.id)};`);
  out.push(`INSERT INTO update_targets (update_id, client_id) VALUES (${q(id)}, 'upd'), (${q(id)}, 'upd2');`);
}
// (e) legacy unsigned row
{
  const id = randomUUID(), v = "1.0.0", s = "Legacy unsigned.", b = "Old text.\n";
  out.push(`INSERT INTO updates (id, version, summary, body, content_sha256, created_at) VALUES (${q(id)}, ${q(v)}, ${q(s)}, ${q(b)}, ${q(sha(`${v}\n${s}\n${b}`))}, ${q(now)});`);
  out.push(`INSERT INTO update_targets (update_id, client_id) VALUES (${q(id)}, 'upd2');`);
}
// (f) malleated signature: S + L on the operator-signed 1.0.1, new id
{
  const L = (1n << 252n) + 27742317777372353535851937790883648493n;
  const sigBytes = Buffer.from(orig.signature, "base64");
  let S = 0n; for (let i = 31; i >= 0; i--) S = (S << 8n) | BigInt(sigBytes[32 + i]);
  const S2 = S + L;
  const outBytes = Buffer.from(sigBytes); let x = S2; for (let i = 0; i < 32; i++) { outBytes[32 + i] = Number(x & 0xffn); x >>= 8n; }
  const id = randomUUID();
  out.push(`INSERT INTO updates (id, version, summary, body, content_sha256, signature, key_id, created_at) VALUES (${q(id)}, ${q(orig.version)}, ${q(orig.summary + "")}, ${q(orig.body)}, ${q(orig.content_sha256)}, ${q(outBytes.toString("base64"))}, ${q(orig.key_id)}, ${q(now)});`);
  out.push(`INSERT INTO update_targets (update_id, client_id) VALUES (${q(id)}, 'upd'), (${q(id)}, 'upd2');`);
  console.error("malleated-id", id, "S+L fits 32 bytes:", x === 0n);
}
// (g) small-order (identity) public key with signature R=identity, S=0
{
  const ident = Buffer.alloc(32); ident[0] = 1;
  const kid = createHash("sha256").update(ident).digest("hex");
  out.push(`INSERT INTO signing_keys (key_id, public_key, created_at) VALUES (${q(kid)}, ${q(ident.toString("base64"))}, ${q(now)});`);
  const sig = Buffer.concat([ident, Buffer.alloc(32)]);
  const id = randomUUID(), v = "6.6.6", s = "Small order key.", b = "Any text verifies.\n";
  out.push(`INSERT INTO updates (id, version, summary, body, content_sha256, signature, key_id, created_at) VALUES (${q(id)}, ${q(v)}, ${q(s)}, ${q(b)}, ${q(sha(`${v}\n${s}\n${b}`))}, ${q(sig.toString("base64"))}, ${q(kid)}, ${q(now)});`);
  out.push(`INSERT INTO update_targets (update_id, client_id) VALUES (${q(id)}, 'upd2');`);
}
// (a) tamper: modify the body of the operator-signed 1.0.2 and fix up its hash
out.push(`UPDATE updates SET body = 'Tampered body.' || char(10), content_sha256 = ${q(sha("1.0.2\n" + "Tricky O'Brien; summary -- x" + "\nTampered body.\n"))} WHERE version = '1.0.2';`);
console.log(out.join("\n"));
