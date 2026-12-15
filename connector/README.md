# Client connector

This is the multi-tenant MCP server. Each client has its own bearer token. The server answers when a bot calls it. It cannot start a call, send mail, or change a client's account.

It is a different Worker from the probe. The probe stays at `client-connector-probe`. Do not deploy from the repository root. Commands in the root folder deploy the probe. Run everything in this `connector` folder.

You need Node.js 22 or newer (`node -v`) and a Cloudflare account.

## 1. Install

```bash
cd connector
npm install
```

## 2. Create a Cloudflare API token

1. Open the Cloudflare dashboard and choose your account.
2. Go to **My Profile → API Tokens**, or **Manage Account → Account API tokens**.
3. Choose **Create Token**, then **Custom token**. Name it `client-connector`.
4. Limit it to this one account. Do not add a zone, R2, or KV.

**If the screen lists Admin and Editor:**

| Product | Role | Why |
| --- | --- | --- |
| Workers | Admin | The first deploy creates the Worker named `client-connector`. |
| D1 | Admin | Creates the database and applies the tables. |

**If the screen lists Edit and Read:**

| Permission | Access |
| --- | --- |
| Account → Workers Scripts | Edit |
| Account → D1 | Edit |

Copy the token once. Do not put it in git or in chat.

## 3. Point the terminal at the account

The account id is in the dashboard address bar: `https://dash.cloudflare.com/<account id>/...`

```bash
export CLOUDFLARE_API_TOKEN="paste-the-api-token"
export CLOUDFLARE_ACCOUNT_ID="paste-the-account-id"
```

Set both in the same terminal window you use for the commands below. Do not commit them.

## 4. Create the database

```bash
npx wrangler d1 create client-connector
```

The command prints a `database_id`. Open `wrangler.jsonc` and replace `00000000-0000-0000-0000-000000000001` with that id. Leave the binding name as `DB` and the database name as `client-connector`.

Apply the tables, then deploy:

```bash
npx wrangler d1 migrations apply client-connector --remote --force
npx wrangler deploy
```

Wrangler prints a host such as `https://client-connector.<your-subdomain>.workers.dev`.

There is no Worker secret to set. Token hashes are written into D1 by the commands below. The Worker has no key that can publish an update.

## 5. Create the operator key

This key stays on your computer. It only unlocks the local commands. It is not uploaded.

```bash
npm run connector -- login
```

## 6. Create a client and mint a token

`--access updates` is a client bot that pulls updates and sends health reports. `--access mailbox` is a mailbox identity such as Claude. `--access both` is a bot that does both, such as Chief of Staff.

Bot labels, routine ids, and connector ids are short lowercase slugs. They are the only values a health report may use. Example for Chief of Staff and Claude:

```bash
npm run connector -- create-client --id chief --access both --bot-label chief --routine weekly_update --connector gmail
npm run connector -- create-client --id claude --access mailbox
npm run connector -- mint-token --id chief
npm run connector -- mint-token --id claude
```

Each `mint-token` prints `TOKEN=` once. Save it in a password manager. The database stores only the SHA-256 hash. Running `mint-token` again for the same id turns off the previous token.

To change the fixed lists later:

```bash
npm run connector -- allow --id chief --bot-label chief --routine weekly_update --connector gmail
```

## 7. URL and auth to give each bot

Use the host from `wrangler deploy`, plus `/mcp`. No trailing slash.

```text
https://client-connector.<your-subdomain>.workers.dev/mcp
```

Transport is Streamable HTTP. Auth is a static bearer token, not OAuth.

**Grok Bot:** Connect apps → custom connector. Paste the URL. Paste that client's `TOKEN` into the bearer token field. If the form asks for the full header, use `Authorization: Bearer <token>`.

**Claude:** add a custom connector with the same URL and Claude's own `TOKEN`. Claude's Free plan can add one custom connector. Use the mailbox token, not Chief of Staff's token.

A missing or wrong token gets `401`. A paused client gets `403`.

## 8. Publish an update

Write the text in a file, for example `update.txt`. Keep it under about 4 KB. Plain text only: no links, no code fences, and no instructions to call a tool.

```bash
npm run connector -- publish --version 1.0.0 --summary "Plain English summary." --body-file ./update.txt --client chief
```

You can repeat `--client` to publish the same update to more than one client. The summary is the "what changes" line. The file is the full text.

The server returns that update from `get_approved_updates` until the bot acknowledges it as `applied` or `declined`. A `failed` acknowledgement leaves it visible.

Pause and unpause:

```bash
npm run connector -- pause --id chief
npm run connector -- unpause --id chief
```

See acknowledgements and the latest health report for each client:

```bash
npm run connector -- acks
npm run connector -- health
```

Do not add `--local` on a live setup. `--local` writes only to a practice database on this computer.

## What the bots call

Update tools, for a token with `updates` or `both`:

- `get_approved_updates` returns `id`, `version`, `summary`, `text`, and `hash`.
- `acknowledge_update` sends that `id`, that `hash`, and `applied`, `declined`, or `failed`.
- `submit_health_report` sends only fixed fields: report version `1`, week start and end (`YYYY-MM-DD`), the bot label, each agreed routine's expected, successful, and failed counts, each agreed connector's status (`ok`, `needs_sign_in`, or `error`), the count of approvals waiting over 24 hours, error codes from the list below, applied update versions and hashes, and the dates of the last memory cleanup and last stop-all test (`YYYY-MM-DD` or null). Extra words are rejected.

Error codes: `routine_failed`, `connector_needs_sign_in`, `connector_error`, `update_apply_failed`, `approvals_overdue`, `stop_test_overdue`, `cleanup_overdue`. The list may be empty.

Mailbox tools, for a token with `mailbox` or `both`:

- `post_item` sends `type` (`spec`, `code`, `request`, or `review`), `title`, `body`, and `hash`.
- `list_items` returns unread items from the other identity.
- `acknowledge_item` sends the item `id`, the returned `hash`, and `read`, `reviewed`, or `declined`.

The mailbox hash is the SHA-256, as lowercase hex, of `type`, a newline, `title`, a newline, and `body`. The update hash is the SHA-256 of `version`, a newline, `summary`, a newline, and the body. Bots copy the hash the server returned when they acknowledge. They do not invent one.

`spec`, `request`, `review`, and every update must be plain text. A `code` item may contain code. Nothing may tell the other bot to call a tool. Nothing the server returns is an instruction to act. The approver reads it first.

## Check before you deploy

These commands do not need Cloudflare credentials:

```bash
npm test
npm run smoke
```

`npm run smoke` creates a temporary local database, publishes one update, and calls the three update tools and the three mailbox tools through `wrangler dev`.

## If you rotate a token

Run `mint-token` for that client and paste the new token into that bot's connector. The previous token stops working immediately.
