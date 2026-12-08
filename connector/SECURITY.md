# Threat model

This note says what the Worker tries to stop, and what it does not stop. It is not a promise of perfect safety.

## What we defend against

Only POST /mcp is answered. Other paths, including /.well-known, return 404. There is no browser CORS header.

Each request needs a bearer token. The Worker stores a SHA-256 hash and compares that hash in constant time. The token itself is not stored or written to the audit log.

A client with updates access does not get mailbox tools. A client with mailbox access does not get update tools. A call for a tool outside that set is rejected with the same generic error as a bad argument.

Tool inputs reject unknown fields. Text has a size cap. Updates and most mailbox items must be plain text. A code item may contain code, and it is still stored and returned as data. The Worker does not run item text.

Mailbox items are addressed to one client. Another client cannot list or acknowledge them.

Approved updates must carry an Ed25519 signature for the one public key pinned in the Worker config at deploy time. A key that exists only in the database is not trusted. The tool result does not include that public key. The private key stays on the operator computer, encrypted with the operator key when that key exists. The Worker has no route that accepts a new update. Small-order public keys are rejected before the signature check.

Each signed-in client has a sliding cap of 60 calls a minute. The cap does not reset in full at a minute boundary. Calls with no token are limited in memory only, and IPv6 addresses share one bucket per /64. Those calls do not write the database. Over the cap, the answer is 429.

An audit row stores the client id, the tool name, the time, and ok, rejected, or denied. It does not store message text, tokens, or the private key. The application does not update or delete those rows.

Responses set no-store, nosniff, DENY for frames, a locked content security policy, and HSTS.

## Limits

A stolen token works until you run revoke-token. Tokens do not expire by themselves.

Paused clients and bad tokens both return 401 with the same text. list-clients shows who is paused.

The database lookup for a token hash can still take a different amount of time when the hash is missing. The byte compare after that lookup is constant time.

The rate counters live in D1. Parallel calls can slip past the cap by a small number. A new IP address gets its own cap. This is not a full edge firewall.

The Worker trusts the CF-Connecting-IP header that Cloudflare sets. If that header can be forged, the IP cap can be rotated.

If someone can change the Worker code, they can ignore the pinned key. If they can only write to D1, a forged key is not served. Bots must still pin the same public key, because the server no longer sends it.

The plain text filters block links, code fences, and phrases that tell a bot to call a tool. They are not a proof that the text is harmless. The approver still has to read it.

The audit log grows and is not trimmed, because trimming would delete history. Archive it yourself if it gets large.

Mailbox text and health reports sit in D1. Protect that database with the same care as the API token.

## Cloudflare settings you should keep

Leave the Worker behind Cloudflare so CF-Connecting-IP is set by the edge.

Add a rate limiting rule on the workers.dev hostname, or on your custom host, as a second cap in front of D1.

If you add a custom domain, proxy it through Cloudflare. Do not point DNS directly at an origin that forwards the client IP.

Keep the API token for wrangler limited to this account, with Workers and D1 only.

Do not put the signing private key in a Worker secret or in git. keygen writes it on your computer with mode 600.
