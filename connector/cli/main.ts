import { randomBytes, randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import { sha256Hex } from "../src/auth";
import { many, one, parseArgs } from "./args";
import { executeSql, type D1Call } from "./d1";
import { ensureOperatorKey, requireOperatorKey } from "./operator-key";
import {
  ACKS_SQL,
  HEALTH_SQL,
  insertClientSql,
  mintTokenSql,
  publishSql,
  replaceAllowlistSql,
  selectClientSql,
  selectClientsSql,
  setPausedSql,
} from "./statements";
import { parseAccess, prepareUpdate, requireClientId, requireSlugList } from "./validate";

const HELP = `Usage:
  connector login
  connector create-client --id <slug> --access updates|mailbox|both [--bot-label <slug> ...] [--routine <slug> ...] [--connector <slug> ...] [--local]
  connector allow --id <slug> [--bot-label <slug> ...] [--routine <slug> ...] [--connector <slug> ...] [--local]
  connector mint-token --id <slug> [--local]
  connector pause --id <slug> [--local]
  connector unpause --id <slug> [--local]
  connector publish --version <1.2.3> --summary <text> --body-file <path> --client <slug> [--client <slug> ...] [--local]
  connector acks [--local]
  connector health [--local]

Add --local to use the wrangler dev database. Without --local, commands use the remote D1 database and need CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID.
The operator key from login never leaves this computer. The Worker has no publish key.`;

function callFrom(args: { local: boolean; persistTo?: string }): D1Call {
  return { local: args.local, persistTo: args.persistTo };
}

function rows(results: unknown[][]): Record<string, unknown>[] {
  const first = results[0] ?? [];
  return first.filter((row): row is Record<string, unknown> => typeof row === "object" && row !== null);
}

async function main(): Promise<void> {
  const args = parseArgs(process.argv.slice(2));
  if (args.command === "help" || args.flags.has("help")) {
    console.log(HELP);
    return;
  }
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
  const needsId = args.command === "create-client" || args.command === "allow" || args.command === "mint-token" || args.command === "pause" || args.command === "unpause";
  const id = needsId ? requireClientId(one(args.flags, "id")) : undefined;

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
    const token = randomBytes(32).toString("base64url");
    const at = new Date().toISOString();
    await executeSql(mintTokenSql({ clientId, tokenHash: await sha256Hex(token), at }), call);
    console.log("# Shown once. Put this token in the connector. It cannot be shown again.");
    console.log(`CLIENT=${clientId}`);
    console.log(`TOKEN=${token}`);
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
    await executeSql(
      publishSql({
        id: updateId,
        version: prepared.version,
        summary: prepared.summary,
        body: prepared.body,
        hash: prepared.hash,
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
