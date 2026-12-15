import { randomBytes, randomUUID } from "node:crypto";
import { lstat, readFile } from "node:fs/promises";
import { sha256Hex } from "../src/auth";
import { verifySignature, updateSignMaterial } from "../src/sign";
import { many, one, parseArgs } from "./args";
import { executeSql, type D1Call } from "./d1";
import { defaultKeyDir, formatClientLine, generateKeypair, readPublicKey, signUpdate, writeTokenFile } from "./keys";
import { ensureOperatorKey, requireOperatorKey } from "./operator-key";
import {
  ACKS_SQL,
  HEALTH_SQL,
  LIST_CLIENTS_SQL,
  activeTokenCountSql,
  insertClientSql,
  mintTokenSql,
  publishSql,
  registerKeySql,
  replaceAllowlistSql,
  revokeTokenSql,
  selectClientSql,
  selectClientsSql,
  selectKeySql,
  setPausedSql,
} from "./statements";
import { parseAccess, prepareUpdate, requireClientId, requireSlugList } from "./validate";

const HELP = `Usage
  connector login
  connector keygen [--out <folder>]
  connector register-key [--out <folder>] [--local]
  connector create-client --id <slug> --access updates|mailbox|both [--bot-label <slug>] [--routine <slug>] [--connector <slug>] [--local]
  connector allow --id <slug> [--bot-label <slug>] [--routine <slug>] [--connector <slug>] [--local]
  connector mint-token --id <slug> [--local]
  connector revoke-token --id <slug> [--local]
  connector list-clients [--local]
  connector pause --id <slug> [--local]
  connector unpause --id <slug> [--local]
  connector publish --version 1.2.3 --summary <text> --body-file <path> --client <slug> [--client <slug>] [--out <folder>] [--local]
  connector acks [--local]
  connector health [--local]

--local uses the practice database on this computer. --remote uses live D1 and needs CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID.
Every command prints [local] or [REMOTE] first.
The operator key and the signing private key stay on this computer.`;

function callFrom(args: { local: boolean; persistTo?: string }): D1Call {
  return { local: args.local, persistTo: args.persistTo };
}

function targetLine(remote: boolean): string {
  return remote ? "[REMOTE]" : "[local]";
}

function requireRemoteEnv(remote: boolean): void {
  if (!remote) return;
  if (!process.env.CLOUDFLARE_API_TOKEN || !process.env.CLOUDFLARE_ACCOUNT_ID) {
    throw new Error("CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID are required for --remote.");
  }
}

function rows(results: unknown[][]): Record<string, unknown>[] {
  const first = results[0] ?? [];
  return first.filter((row): row is Record<string, unknown> => typeof row === "object" && row !== null);
}

async function main(): Promise<void> {
  const args = parseArgs(process.argv.slice(2));
  console.log(targetLine(args.remote));
  if (args.command === "help" || args.flags.has("help")) {
    console.log(HELP);
    return;
  }
  requireRemoteEnv(args.remote);
  if (args.command === "login") {
    const result = await ensureOperatorKey();
    console.log(
      result.created
        ? `Operator key created at ${result.path}. It stays on this computer and is not sent to the Worker.`
        : `Operator key is already at ${result.path}.`,
    );
    return;
  }

  await requireOperatorKey();
  const call = callFrom(args);
  const needsId =
    args.command === "create-client" ||
    args.command === "allow" ||
    args.command === "mint-token" ||
    args.command === "revoke-token" ||
    args.command === "pause" ||
    args.command === "unpause";
  const id = needsId ? requireClientId(one(args.flags, "id")) : undefined;

  const keyDir = one(args.flags, "out") ?? defaultKeyDir();

  if (args.command === "keygen") {
    const result = await generateKeypair(keyDir);
    console.log(result.created ? `Keypair created in ${keyDir}.` : `Keypair already exists in ${keyDir}.`);
    console.log(`Key id ${result.keyId}`);
    return;
  }

  if (args.command === "register-key") {
    const key = await readPublicKey(keyDir);
    await executeSql(registerKeySql({ keyId: key.keyId, publicKey: key.publicKey, createdAt: new Date().toISOString() }), call);
    console.log(`Registered key ${key.keyId}.`);
    return;
  }

  if (args.command === "revoke-token") {
    const clientId = requireClientId(id);
    const count = rows(await executeSql(activeTokenCountSql(clientId), call));
    if (Number(count[0]?.n ?? 0) === 0) {
      console.log(`No active token for ${clientId}.`);
      return;
    }
    await executeSql(revokeTokenSql(clientId, new Date().toISOString()), call);
    console.log(`Revoked the active token for ${clientId}.`);
    return;
  }

  if (args.command === "list-clients") {
    const list = rows(await executeSql(LIST_CLIENTS_SQL, call));
    if (list.length === 0) {
      console.log("No clients.");
      return;
    }
    for (const row of list) {
      console.log(
        formatClientLine({
          id: String(row.id),
          access: String(row.access),
          paused: Number(row.paused),
          created_at: typeof row.created_at === "string" ? row.created_at : null,
          last_used: typeof row.last_used === "string" ? row.last_used : null,
        }),
      );
    }
    return;
  }

  if (args.command === "create-client") {
    const clientId = requireClientId(id);
    const access = parseAccess(one(args.flags, "access"));
    const botLabels = requireSlugList(many(args.flags, "bot-label"), "Bot labels");
    const routineIds = requireSlugList(many(args.flags, "routine"), "Routine ids");
    const connectorIds = requireSlugList(many(args.flags, "connector"), "Connector ids");
    if (access !== "mailbox" && botLabels.length === 0) {
      throw new Error("An updates client needs at least one --bot-label.");
    }
    await executeSql(
      insertClientSql({
        id: clientId,
        access,
        botLabels,
        routineIds,
        connectorIds,
        createdAt: new Date().toISOString(),
      }),
      call,
    );
    console.log(`Created client ${clientId} with access ${access}.`);
    return;
  }

  if (args.command === "allow") {
    const clientId = requireClientId(id);
    const existing = rows(await executeSql(selectClientSql(clientId), call));
    const access = existing[0]?.access;
    if (existing.length === 0 || typeof access !== "string") throw new Error("No client with that id.");
    const botLabels = requireSlugList(many(args.flags, "bot-label"), "Bot labels");
    const routineIds = requireSlugList(many(args.flags, "routine"), "Routine ids");
    const connectorIds = requireSlugList(many(args.flags, "connector"), "Connector ids");
    if (access !== "mailbox" && botLabels.length === 0) throw new Error("An updates client needs at least one --bot-label.");
    await executeSql(replaceAllowlistSql({ id: clientId, botLabels, routineIds, connectorIds }), call);
    console.log(`Updated allowlists for ${clientId}.`);
    return;
  }

  if (args.command === "mint-token") {
    const clientId = requireClientId(id);
    const existing = rows(await executeSql(selectClientSql(clientId), call));
    if (existing.length === 0) throw new Error("No client with that id.");
    const outFile = one(args.flags, "out-file");
    if (outFile === undefined) throw new Error("mint-token needs --out-file so the token is not printed.");
    try {
      await lstat(outFile);
      throw new Error("Refusing to write the token because that path already exists.");
    } catch (error) {
      if (error instanceof Error && error.message.startsWith("Refusing to write")) throw error;
      if ((error as { code?: string }).code !== "ENOENT") throw error;
    }
    const token = randomBytes(32).toString("base64url");
    const at = new Date().toISOString();
    await executeSql(mintTokenSql({ clientId, tokenHash: await sha256Hex(token), at }), call);
    await writeTokenFile(outFile, `TOKEN=${token}\n`);
    console.log(`Token for ${clientId} written to ${outFile}.`);
    return;
  }

  if (args.command === "pause" || args.command === "unpause") {
    const clientId = requireClientId(id);
    const existing = rows(await executeSql(selectClientSql(clientId), call));
    if (existing.length === 0) throw new Error("No client with that id.");
    await executeSql(setPausedSql(clientId, args.command === "pause"), call);
    console.log(args.command === "pause" ? `Paused ${clientId}.` : `Unpaused ${clientId}.`);
    return;
  }

  if (args.command === "publish") {
    const version = one(args.flags, "version");
    const summary = one(args.flags, "summary");
    const bodyFile = one(args.flags, "body-file");
    const clientIds = many(args.flags, "client").map((value) => requireClientId(value));
    if (version === undefined || summary === undefined || bodyFile === undefined) {
      throw new Error("publish needs --version, --summary, and --body-file.");
    }
    if (clientIds.length === 0) throw new Error("publish needs at least one --client.");
    const prepared = await prepareUpdate({ version, summary, body: await readFile(bodyFile, "utf8") });
    const found = rows(await executeSql(selectClientsSql(clientIds), call));
    const byId = new Map(found.map((row) => [String(row.id), row]));
    for (const clientId of clientIds) {
      const row = byId.get(clientId);
      if (row === undefined) throw new Error(`No client ${clientId}.`);
      if (row.access !== "updates" && row.access !== "both") throw new Error(`${clientId} cannot receive updates.`);
      if (Number(row.paused) !== 0) throw new Error(`${clientId} is paused.`);
    }
    const updateId = randomUUID();
    const signed = await signUpdate(keyDir, {
      id: updateId,
      version: prepared.version,
      summary: prepared.summary,
      body: prepared.body,
      clientIds,
    });
    const registered = rows(await executeSql(selectKeySql(signed.keyId), call));
    if (registered.length === 0) throw new Error("The signing key is not registered.");
    const publicKey = (await readPublicKey(keyDir)).publicKey;
    const valid = await verifySignature(
      publicKey,
      signed.signature,
      updateSignMaterial(prepared.version, prepared.summary, prepared.body, clientIds, updateId),
    );
    if (!valid) throw new Error("The update was rejected.");
    await executeSql(
      publishSql({
        id: updateId,
        version: prepared.version,
        summary: prepared.summary,
        body: prepared.body,
        hash: prepared.hash,
        signature: signed.signature,
        keyId: signed.keyId,
        clientIds,
        createdAt: new Date().toISOString(),
      }),
      call,
    );
    console.log(`Published ${prepared.version} (${updateId}) to ${clientIds.join(", ")}.`);
    return;
  }

  if (args.command === "acks") {
    const list = rows(await executeSql(ACKS_SQL, call));
    if (list.length === 0) {
      console.log("No acknowledgements.");
      return;
    }
    for (const row of list) {
      console.log(`${row.client_id} ${row.update_id} ${row.status} ${row.content_sha256} ${row.acked_at}`);
    }
    return;
  }

  if (args.command === "health") {
    const list = rows(await executeSql(HEALTH_SQL, call));
    if (list.length === 0) {
      console.log("No health reports.");
      return;
    }
    for (const row of list) {
      console.log(`${row.client_id} ${row.received_at}`);
      console.log(String(row.report_json));
    }
    return;
  }

  throw new Error(`Unknown command ${args.command}.\n\n${HELP}`);
}

main().catch((error: unknown) => {
  const message = error instanceof Error ? error.message : "Command failed";
  console.error(message);
  process.exitCode = 1;
});
