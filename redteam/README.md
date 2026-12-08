# Red-team kit for PR #4

Local only. Never point these at workers.dev or use `--remote`.

```bash
unset CLOUDFLARE_API_TOKEN CLOUDFLARE_ACCOUNT_ID; export WRANGLER_SEND_METRICS=false
export CLIENT_CONNECTOR_OPERATOR_KEY_FILE=$PWD/../fake-keys/operator.key
S=$PWD/../state; K=$PWD/../fake-keys/signing; cd connector
npx wrangler d1 migrations apply client-connector --local --persist-to $S
C="npm run -s connector --"
$C login && $C keygen --out $K && $C register-key --out $K --local --persist-to $S
$C create-client --id chief --access both --bot-label chief --routine weekly_update --connector gmail --local --persist-to $S
$C create-client --id alice --access mailbox --local --persist-to $S
$C create-client --id bob --access mailbox --local --persist-to $S
$C create-client --id upd --access updates --bot-label upd --local --persist-to $S
$C create-client --id upd2 --access updates --bot-label upd2 --local --persist-to $S
$C create-client --id paused --access both --bot-label paused --local --persist-to $S
for c in chief alice bob upd upd2 paused; do $C mint-token --id $c --local --persist-to $S > ../../fake-keys/tokens/$c.env; done
$C pause --id paused --local --persist-to $S
# publish 1.0.1 to upd+upd2 and 1.0.2 to upd with --out $K --local --persist-to $S
npx wrangler dev --local --ip 127.0.0.1 --port 8799 --persist-to $S &
BASE=http://127.0.0.1:8799 TOKENS=../../fake-keys/tokens node ../redteam/attack.mjs
npx wrangler d1 execute client-connector --local --persist-to $S --json --command "select id, version, summary, body, content_sha256, signature, key_id from updates" > /tmp/u.json
node ../redteam/forge-updates.mjs /tmp/u.json > /tmp/forge.sql
npx wrangler d1 execute client-connector --local --persist-to $S --file /tmp/forge.sql
```

Unit exploits: `cd connector && npx tsx --test test/redteam.test.ts` (all 18 fail on PR #4 by design).
