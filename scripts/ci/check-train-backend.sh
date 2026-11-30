#!/usr/bin/env bash
set -euo pipefail

image=${1:?Usage: check-train-backend.sh LOCAL_IMAGE}
docker image inspect "$image" --format 'Testing image {{.Id}}'

tmp=$(mktemp -d)
cid=
cleanup() {
  if [[ -n "$cid" ]]; then docker rm -f "$cid" >/dev/null; fi
  rm -rf -- "$tmp"
}
trap cleanup EXIT

printf '%s\n' 'local-smoke-client-only' > "$tmp/secret"
openssl rand -hex 32 > "$tmp/key"
chmod 0444 "$tmp/secret" "$tmp/key"

cid=$(docker run -d --pull=never \
  --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges \
  --mount "type=bind,src=$tmp/secret,dst=/s/secret,readonly" \
  --mount "type=bind,src=$tmp/key,dst=/bridge/key,readonly" \
  -e TRAIN_CLIENT_SECRET_FILE=/s/secret \
  -e TRAIN_BRIDGE_KEY_FILE=/bridge/key \
  -e TRAIN_CLIENT_ID=smoke \
  -e TRAIN_FRAMEWORK=smoke.invalid \
  -e TSPA_API_BASE=http://tspa.invalid \
  -e TRAIN_TOKEN_URL=http://issuer.invalid/token \
  -e TRAIN_LIVE_ENABLED=false \
  "$image")

# Exercise the image's default entry point and default user.
docker exec "$cid" node --input-type=module -e '
  import assert from "node:assert/strict";
  import {setTimeout as delay} from "node:timers/promises";
  assert.equal(process.getuid(), 1000);
  assert.equal(process.getgid(), 1000);
  let response;
  for (let i = 0; i < 20; i++) {
    try {
      response = await fetch("http://127.0.0.1:3001/healthz",
        {signal: AbortSignal.timeout(1000)});
      break;
    } catch { await delay(250); }
  }
  assert.equal(response?.status, 200);
  assert.deepEqual(await response.json(), {status: "up", liveEnabled: false});
  console.log("PASS healthz HTTP 200, liveEnabled=false, uid/gid=1000/1000");
'

# With live access disabled, the signed observer diagnostic must stop at status.
rc=0
docker exec "$cid" node check-runtime.mjs > "$tmp/diagnostic" || rc=$?
cat "$tmp/diagnostic"
printf 'Diagnostic exit code: %s\n' "$rc"
test "$rc" -eq 1
diff -u - "$tmp/diagnostic" <<'EXPECTED'
{"check":"liveness","ok":true,"code":"BACKEND_UP"}
{"check":"status","ok":false,"code":"live-disabled"}
EXPECTED

printf '%s\n' 'SMOKE PASS: local startup and signed observer status with live access disabled'
