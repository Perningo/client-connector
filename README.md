# Client connector probe

This is a small remote MCP server for one feasibility question: can a scheduled Grok Bot routine call a custom connector on its own?

It is not the multi-tenant connector. It has one shared bearer token, three tools, and a log of the last 20 checks. Nothing here stores client mail, files, or free text.

The server runs on Cloudflare Workers. It speaks Streamable HTTP at `/mcp`. Callers must send `Authorization: Bearer <token>`. The Worker stores only the SHA-256 hash of that token, in the secret `TOKEN_SHA256`.

## Tools

| Tool | Input | Result |
| --- | --- | --- |
| `ping` | none | `{ "time": "<UTC ISO time>", "version": "0.1.0" }` |
| `record_check` | `label`: `manual` or `routine` | `{ "ok": true }` |
| `list_checks` | none | the newest 20 checks |

`manual` means a person asked for the call. `routine` means a schedule asked for it. Each stored row is `timestamp`, `tool` (`record_check`), and `label`. Extra fields and any other label are rejected and are not stored.

## What you need

- Node.js 20 or newer. Check with `node -v`.
- A Cloudflare account.
- A terminal open in this project folder.

You do not need a custom domain. The `workers.dev` address is enough.

## 1. Install the project

```bash
npm install
```

## 2. Create a Cloudflare API token

1. Open the Cloudflare dashboard and choose your account.
2. Go to **My Profile → API Tokens**, or **Manage Account → Account API tokens**.
3. Choose **Create Token**, then **Custom token**. Name it `client-connector-probe`.
4. Add only the permissions below. Include only this one account. Do not add a zone, a domain, R2, or D1.
5. Create the token and copy it once. Cloudflare will not show it again. Do not put it in git, in this file, or in chat.

The token screen uses one of two labels. Use the pair that matches what you see.

**If the screen lists Admin and Editor:**

| Product | Role | Why |
| --- | --- | --- |
| Workers | Admin | The first deploy creates the Worker. Admin also covers later deploys and `wrangler secret put`. Editor cannot create a Worker. |
| Workers KV | Admin | `wrangler kv namespace create` creates the log namespace. |

**If the screen lists Edit and Read (older names):**

| Permission | Access |
| --- | --- |
| Account → Workers Scripts | Edit |
| Account → Workers KV Storage | Edit |

Those older Edit permissions still create the Worker and the namespace. You do not need Workers Routes, Workers Tail, R2, or D1.

## 3. Point wrangler at the account

In the same terminal window, set the API token and the account id. The account id is in the dashboard address bar after you open the account: `https://dash.cloudflare.com/<account id>/...`

```bash
export CLOUDFLARE_API_TOKEN="paste-the-api-token"
export CLOUDFLARE_ACCOUNT_ID="paste-the-account-id"
```

Do not commit either value. They live in the terminal session only.

## 4. Create the KV namespace

```bash
npx wrangler kv namespace create CHECKS
```

The command prints an id. Open `wrangler.jsonc` and replace `0123456789abcdef0123456789abcdef` with that id. Save the file. The binding name must stay `CHECKS`.

## 5. Generate the connector token

```bash
npm run generate-token
```

The command prints two lines:

- `TOKEN` is the bearer token. Put this in the MCP client. Do not commit it.
- `TOKEN_SHA256` is the hash. This is the Worker secret. It is not the token. Giving the hash to the client will not work.

Store the token in a password manager.

## 6. Deploy, then set the secret

Deploy first so the Worker exists:

```bash
npx wrangler deploy
```

Wrangler prints a host such as `https://client-connector-probe.<your-subdomain>.workers.dev`.

Then store the hash. When the prompt says to enter a secret value, paste the `TOKEN_SHA256` value only (the 64 hex characters) and press Enter:

```bash
npx wrangler secret put TOKEN_SHA256
```

If you prefer a single command, this one does not add a trailing newline:

```bash
printf '%s' 'paste-the-64-hex-characters' | npx wrangler secret put TOKEN_SHA256
```

Until this secret is set, the server answers `500` with `Auth is not configured`. A wrong or missing bearer token answers `401`.

## 7. URL to give the MCP client

Use the host from `wrangler deploy`, plus `/mcp`. No trailing slash.

```text
https://client-connector-probe.<your-subdomain>.workers.dev/mcp
```

Connector settings:

- Transport: Streamable HTTP
- Auth: static bearer token, not OAuth
- Secret: the `TOKEN` value from step 5

If the client has a single token field, paste the token only. The client adds `Authorization: Bearer`. If it asks for the full header, use `Authorization: Bearer <token>`.

## 8. See whether a routine called it

1. In chat, ask the bot to call `record_check` with label `manual`.
2. Add a routine whose only job is to call `record_check` with label `routine`.
3. After that routine's scheduled time, call `list_checks`.

A row with `"label": "routine"` means the schedule called this server. A log that contains only `manual` means the schedule did not call it. `ping` does not write a row.

## Check the code before you deploy

These commands do not need Cloudflare credentials:

```bash
npm test
npm run smoke
```

`npm run smoke` starts a local `wrangler dev`, then checks `initialize`, `tools/list`, and `ping` with a valid token, and checks that a missing token returns 401. It also writes one `routine` check into local KV.

For a local server you can call yourself:

```bash
npm run generate-token
```

Copy the hash into `.dev.vars` (this file is gitignored; start from `.dev.vars.example`):

```text
TOKEN_SHA256=<the hash>
```

```bash
npm run dev
```

The local URL is `http://127.0.0.1:8787/mcp`.

## Limits

- One token for the whole server. This probe is not split per client.
- The log is one KV key. Two checks that land at the same moment can drop one of them. A weekly routine and an occasional manual check are enough for this test.
- The public URL is not a secret. The bearer token is. Rotate it by running `npm run generate-token` again and updating both the Worker secret and the connector.
