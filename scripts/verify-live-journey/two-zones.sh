#!/usr/bin/env bash
# The live journey on two kind zones: one run from the browser whose seven steps all pass, linked by its
# request id, by the channel's binding and by the token it acquired; then a run after a revocation that
# stops where the credential is presented.
#
#   PLAYWRIGHT_MODULE=<playwright package> scripts/verify-live-journey/two-zones.sh --out DIR
#
#   1 the two zones   KEEP=1 scripts/verify-connector-channel/kind.sh, its own proof included
#   2 zone A          scripts/verify-common-path/common-path.sh --zone-only
#   3 the journey     scripts/verify-revocation-route/verify.sh on zone A, with ROUTE_JOURNEY and JOURNEY_PAIR
#
# The runner, the Participant, the connector, the verification service, the token store, the guard and the
# resource are zone A's. The report's request starts at zone B's caller and comes through the attested
# channel. So here zone B opens the channel and guard-a decides, where docs/scenarios.md has gateway-a open
# it and guard-b decide; and the hand-over of the report to zone B is this proof's own (report-from-peer.mjs).
#
# PAIR=<dir> reuses the zones of an earlier run of step 1. KEEP=1 leaves the clusters. Needs what the three
# scripts need. Never run by CI, nor twice at once on one machine. Exit: 0 when the journey's proof passed.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"; cd "$root"
[ "${1:-}" = --out ] && [ -n "${2:-}" ] && [ $# = 2 ] || { echo "usage: $0 --out DIR" >&2; exit 2; }
[ -n "${PLAYWRIGHT_MODULE:-}" ] || { echo "PLAYWRIGHT_MODULE is required" >&2; exit 2; }
mkdir -p "$2"; out=$(cd "$2" && pwd)
case $out/ in "$root"/*) echo "--out is inside the repository" >&2; exit 2;; esac
[ -z "$(ls -A "$out")" ] || { echo "--out $out is not empty" >&2; exit 2; }
owned=""
finish() { if [ -n "$owned" ] && [ -z "${KEEP:-}" ]; then kind delete clusters ztd-atls-a ztd-atls-b >/dev/null 2>&1 || true; docker rm -f kind-registry-atls >/dev/null 2>&1 || true; fi; }
trap finish EXIT
if [ -z "${PAIR:-}" ]; then
  ! kind get clusters 2>/dev/null | grep -q '^ztd-atls-[ab]$' || { echo "refusing to replace the clusters ztd-atls-a and ztd-atls-b" >&2; exit 2; }
  ! docker inspect kind-registry-atls >/dev/null 2>&1 || { echo "refusing to replace the registry kind-registry-atls" >&2; exit 2; }
  owned=yes PAIR=$out/pair
  echo "== 1 the two zones"; KEEP=1 STEP_TIMEOUT=30m ZTD_EVIDENCE_DIR="$PAIR" scripts/verify-connector-channel/kind.sh > "$out/pair.log" 2>&1 || { tail -5 "$out/pair.log"; exit 1; }
fi
PAIR=$(cd "$PAIR" && pwd)
echo "== 2 zone A"; scripts/verify-common-path/common-path.sh --run "$PAIR" --out "$out/zone-a" --zone-only > "$out/zone-a.log" 2>&1 || { tail -5 "$out/zone-a.log"; exit 1; }
echo "== 3 the journey"
ROUTE_JOURNEY=1 JOURNEY_PAIR=$PAIR ZONE_OUT=$out/zone-a REVOCATION_ROUTE_KIND_CLUSTER=ztd-atls-a REVOCATION_ROUTE_REGISTRY_NAME=kind-registry-atls \
  REVOCATION_ROUTE_HOST_REGISTRY=${ATLS_HOST_REGISTRY:-127.0.0.1:5007} scripts/verify-revocation-route/verify.sh --out "$out/route"
