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

If this Worker is already deployed, run the migration command again before you use the new tools. That adds the mailbox recipient column, signature columns, the audit log, and the rate limit table. Old mailbox rows are marked for chief. Old updates have no signature and will not be shown until you publish them again.

## Keys and clients

```bash
npm run connector -- login
npm run connector -- keygen
npm run connector -- register-key
npm run connector -- create-client --id chief --access both --bot-label chief --routine weekly_update --connector gmail
npm run connector -- create-client --id claude --access mailbox
npm run connector -- mint-token --id chief
npm run connector -- mint-token --id claude
```

keygen writes the keypair in /workspace/secure with file mode 600. Pass --out to use another folder. The command prints the key id and does not print the private key.

Save each TOKEN in a password manager. mint-token shows it once. The database stores only a hash.

```bash
npm run connector -- publish --version 1.0.0 --summary "Plain English summary." --body-file ./update.txt --client chief
```

publish signs the update on this computer and writes it to D1. The Worker shows it only when the signature matches the registered public key.

## What to give a bot

Use the host from wrangler deploy plus /mcp.

```text
https://client-connector.<subdomain>.workers.dev/mcp
```

Transport is Streamable HTTP. Auth is a bearer token, not OAuth. Use that bot's TOKEN.

A wrong token, a missing token, and a paused client all get 401 with the same text. Only POST /mcp is served. Every other path gets 404.

## Tools

Update tools are get_approved_updates, acknowledge_update, and submit_health_report.

Mailbox tools are post_item, list_items, and acknowledge_item.

post_item needs to, the other client id. list_items returns unread items addressed to the caller. acknowledge_item works only for that recipient.

The mailbox hash is the SHA-256 hex of type, a newline, to, a newline, title, a newline, and body.

get_approved_updates returns id, version, summary, text, hash, signature, keyId, and publicKey. The hash for acknowledge_update is the content hash. A bot that checks signatures should pin the public key you share, and not trust a different key id.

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

Do not add --local on the live server. --local uses a practice database on this computer.

## Check first

```bash
npm test
npm run smoke
```
