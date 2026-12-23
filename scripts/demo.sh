#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export PYTDF_STATE="$(mktemp -d)/state"
export PYTDF_DEMO=1 PYTDF_ISSUER=https://demo.local PYTDF_AUDIENCE=pytdf
export PYTDF_KAS_PASSPHRASE="$(python -c 'import secrets;print(secrets.token_urlsafe(48))')"
export PYTDF_URL=http://127.0.0.1:18088
python -m pytdf demo-init
python -m pytdf serve-dev --port 18088 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true; rm -rf "$(dirname "$PYTDF_STATE")"' EXIT
for i in $(seq 1 30); do
  if curl -fsS "$PYTDF_URL/health" >/dev/null 2>&1; then break; fi
  sleep 1
done
export PYTDF_TOKEN="$(python -m pytdf demo-token policy-admin --role policy-admin)"
python -m pytdf --loopback-http publish-policy confidential '{"all":["project:alpha"],"any":["clearance:secret","clearance:top-secret"],"deny":["suspended"]}'
export PYTDF_TOKEN="$(python -m pytdf demo-token alice --role encrypt --role decrypt --attr project:alpha --attr clearance:secret)"
printf 'An example private engineering document.\n' > "$PYTDF_STATE/input.txt"
python -m pytdf --loopback-http protect "$PYTDF_STATE/input.txt" "$PYTDF_STATE/input.tdf" confidential
python -m pytdf --loopback-http recover "$PYTDF_STATE/input.tdf" "$PYTDF_STATE/recovered.txt"
cmp "$PYTDF_STATE/input.txt" "$PYTDF_STATE/recovered.txt"
export PYTDF_TOKEN="$(python -m pytdf demo-token bob --role decrypt --attr project:alpha)"
if python -m pytdf --loopback-http recover "$PYTDF_STATE/input.tdf" "$PYTDF_STATE/denied.txt"; then echo 'Unexpected access'; exit 1; fi
test ! -e "$PYTDF_STATE/denied.txt"
python -m pytdf verify-audit
echo 'PASS: encrypted file recovery, unauthorized denial, audit chain'
