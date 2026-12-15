# Client connector

This server answers when a bot calls it. It does not start calls or send mail.

Run every command in this connector folder. The repository root is the probe. Do not deploy from there.

You need Node.js 22 or newer and a Cloudflare account.

## Token permissions

Create a custom token for this one account. Do not add a zone, KV, or R2.

If the screen lists Admin and Editor, set Workers to Admin and D1 to Admin.

If the screen lists Edit and Read, set Workers Scripts to Edit and D1 to Edit.

## Deploy

```bash
cd connector
npm install
export CLOUDFLARE_API_TOKEN="paste the api token"
export CLOUDFLARE_ACCOUNT_ID="paste the account id"
npx wrangler d1 create client-connector
```

Put the printed database id in wrangler.jsonc in place of 00000000-0000-0000-0000-000000000001.

```bash
npx wrangler d1 migrations apply client-connector --remote --force
npx wrangler deploy
```

There is no Worker secret. The signing private key stays on your computer.

If this Worker is already deployed, run the migration command again before you use the new tools. That adds the mailbox recipient column, signature columns, the audit log, the rate limit table, and the audit hash chain. Old mailbox rows are marked for chief. Old updates have no signature and will not be shown until you publish them again.

## Keys and clients

```bash
npm run connector -- login
npm run connector -- keygen
npm run connector -- register-key --remote
npm run connector -- create-client --id chief --access both --bot-label chief --routine weekly_update --connector gmail --remote
npm run connector -- create-client --id claude --access mailbox --remote
npm run connector -- mint-token --id chief --out-file ./chief.token --remote
npm run connector -- mint-token --id claude --out-file ./claude.token --remote
```

keygen writes the keypair in /workspace/secure on Linux, or in your user profile on Windows, with file mode 600. Pass --out to use another folder. On Windows you will see a warning that file mode is not enough by itself. The command prints the key id and does not print the private key. Run login first. keygen refuses to store a plaintext private key.

Copy the key id and the public key into wrangler.jsonc as SIGNING_KEY_ID and SIGNING_PUBLIC_KEY, then deploy again. The Worker trusts only that pinned key. A key written only into D1 is ignored.

mint-token writes the token to a new file and does not print it. It refuses a path that already exists or is a symlink, and it creates the file with mode 600. Save that file in a password manager. The database stores only a hash.

```bash
npm run connector -- publish --version 1.0.0 --summary "Plain English summary." --body-file ./update.txt --client chief --remote
```

publish signs the update on this computer and writes it to D1. The signature covers the update id and a sequence number from the version. Copying that signature onto another id does not verify. Updates signed before this change do not verify either, so publish them again. The Worker shows the update only when the signature matches the pinned key. An older version is not shown again after a newer one was applied. Bots should also keep their own version floor, because deleting acknowledgement rows can show an older signed update again.

## What to give a bot

Use the host from wrangler deploy plus /mcp.

```text
https://client-connector.<subdomain>.workers.dev/mcp
```

Transport is Streamable HTTP. Auth is a bearer token, not OAuth. Use that bot's TOKEN.

A wrong token, a missing token, and a paused client all get 401 with the same text. Only POST /mcp is served. Every other path gets 404.

Every command prints [local] or [REMOTE] on the first line. Commands use the practice database unless you pass --remote. --remote fails when CLOUDFLARE_API_TOKEN or CLOUDFLARE_ACCOUNT_ID is missing.

## Tools

Update tools are get_approved_updates, acknowledge_update, and submit_health_report.

Mailbox tools are post_item, list_items, and acknowledge_item.

post_item needs to, the other client id. list_items returns unread items addressed to the caller. acknowledge_item works only for that recipient.

The mailbox hash is the SHA-256 hex of type, a newline, to, a newline, title, a newline, and body.

get_approved_updates returns id, version, summary, text, hash, signature, and keyId. It does not return the public key. Pin that key in the bot from the file keygen wrote. The hash for acknowledge_update is the content hash.

Outside clients can post mail only to chief. chief can post to other mailbox clients. A paused client does not receive new mail.

Item text is data. It is not run as code.

## Other commands

```bash
npm run connector -- list-clients
npm run connector -- revoke-token --id chief
npm run connector -- pause --id chief
npm run connector -- unpause --id chief
npm run connector -- acks
npm run connector -- health
```

revoke-token turns off the current token and does not create a new one. list-clients shows id, access, paused or active, the created time, and the last used time when a call exists. It does not show tokens or hashes.

Live commands need --remote. Without it, the command stays on this computer.

## Check first

```bash
npm test
npm run smoke
```
