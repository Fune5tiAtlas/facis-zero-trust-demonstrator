#!/usr/bin/env bash
# The zone's entry (deployment/helm/connector-gateway, ingress role) never passes the Participant's
# POST /reset, which only the scenario-hook runner may call: the chart's own Envoy configuration and the
# real Participant, in two containers. Every spelling of the path that could reach the handler is refused
# by the entry or not served; /state through the same entry is the working control, and POST /reset on the
# Participant directly shows that the refusal is the entry's.
#
#   scripts/verify-scenario-hooks/entry-reset.sh
#
# Needs docker, go, helm, curl, openssl.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
# shellcheck source=scripts/tools/pins.env disable=SC1091
. scripts/tools/pins.env

work=$(mktemp -d)
net=ztd-entry-reset-$$
trap 'docker rm -f "$net-participant" "$net-entry" >/dev/null 2>&1 || true; docker network rm "$net" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
failures=0
check() { # check NAME WANTED GOT
  if [ "$2" = "$3" ]; then echo "PASS  $1: $3"; else echo "FAIL  $1: $3, not $2"; failures=$((failures + 1)); fi
}

chart=deployment/helm/connector-gateway
helm template ztd-edge "$chart" -n ztd-m3-b -f "$chart/ci/values.yaml" -f "$chart/ci/ingress-values.yaml" \
  --show-only templates/config.yaml | sed -n '/^  envoy.yaml: |$/,$p' | sed '1d; s/^    //' > "$work/envoy.yaml"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=entry \
  -keyout "$work/tls.key" -out "$work/tls.crt" 2>/dev/null
CGO_ENABLED=0 GOOS=linux go build -o "$work/participant" ./cmd/participant
chmod -R a+rX "$work"; chmod a+r "$work/tls.key"

docker network create "$net" >/dev/null
docker run -d --name "$net-participant" --network "$net" --network-alias ztd-participant -p 127.0.0.1::8080 \
  -e PARTICIPANT_ADDRESS=:8080 -e PARTICIPANT_ADAPTER_MODE=http-sample -e PARTICIPANT_RESOURCE_URL=http://resource.invalid:8080 -v "$work/participant:/participant:ro" --entrypoint /participant "$ENVOY_IMAGE" >/dev/null
docker run -d --name "$net-entry" --network "$net" -p 127.0.0.1::8443 \
  -v "$work/envoy.yaml:/etc/gateway/envoy.yaml:ro" -v "$work/tls.crt:/etc/tls/tls.crt:ro" -v "$work/tls.key:/etc/tls/tls.key:ro" \
  --entrypoint envoy "$ENVOY_IMAGE" -c /etc/gateway/envoy.yaml --log-level warning >/dev/null
entry=https://$(docker port "$net-entry" 8443/tcp | head -1)
direct=http://$(docker port "$net-participant" 8080/tcp | head -1)
call() { curl -sk -m 10 --path-as-is -o /dev/null -w '%{http_code}' "$@" || true; }
for _ in $(seq 30); do [ "$(call "$entry/state")" = 200 ] && break; sleep 1; done

check "control: GET /state through the entry" 200 "$(call "$entry/state")"
check "control: POST /reset on the Participant itself" 200 "$(call -X POST "$direct/reset")"
for path in /reset /reset/ '/reset?x=1' //reset ///reset/ /x/..//reset /./reset /x/../reset /%72eset /%2e/reset /x/%2e%2e/reset; do
  check "POST $path through the entry" 403 "$(call -X POST "$entry$path")"
done
# An escaped slash is not decoded by the entry; the Participant has no handler for what it becomes.
for path in /%2freset /reset%2f /x%2f..%2freset; do
  code=$(call -X POST "$entry$path")
  case $code in 403|404) echo "PASS  POST $path through the entry: $code" ;; *) check "POST $path through the entry" "403 or 404" "$code" ;; esac
done
# Another path's repeated slashes reach the service as they were sent: it answers the redirect to the clean
# path, which a path merged at the entry would not.
check "GET /x//state keeps its slashes" 307 "$(call "$entry/x//state")"
check "GET /resets, another path, reaches the Participant" 404 "$(call "$entry/resets")"
[ "$failures" = 0 ]
