#!/usr/bin/env bash
# The participant-backend mock's events in the operator's browser, on kind (row ZT-74). It runs on the
# cluster that `scripts/verify-guard-catalogue/verify.sh --participant` kept (KEEP=1): the Participant
# in token mode in the mesh, the Connector, the guard with its policy evaluator and the Protected
# Resource. On top of it this script installs the route the IONOS demonstrator uses for IF-01, and the
# application ORCE the operator logs in to:
#
#   1 the zone's node collector (file_log of /var/log/pods, pinned image) exporting over OTLP to the
#     central entry's zone-b listener, which writes zone-b.jsonl to the entry's volume; both configs
#     are scripts/verify-if01-central-feed/stamp.sh's rendered chain (CHAIN), split in two processes,
#     the entry's zone-a pipeline renamed zone-b (the Participant is Zone B's);
#   2 the feed bridge in tls-proxy mode with its forwarder, approving the producers of ztd-m3 for
#     zone-b; the forwarder is the only writer of this bridge (its /ingest has no route);
#   3 Keycloak (realm of deployment/helm/facis-ztd-keycloak, PostgreSQL) and the application ORCE
#     (the IONOS image ecofacis/xfsc-orce:2.0.13, flows and nine assets from
#     scripts/application/install.mjs), behind one TLS front for ui.zt74.test and id.zt74.test;
#   4 a fresh Participant process (rollout restart), the ORCE configured with its run ID and with the
#     current guard and policy run IDs, then one served request and one refused while the policy
#     evaluator is away, as verify.sh's participant.sh asks them;
#   5 the browser (capture.mjs, Playwright Chromium) logs in with PKCE as the operator and the
#     observer and records the Security feed; the records below are collected and cross-checked.
#
# Environment: KUBECONFIG (the kept cluster's), CLUSTER (its name), REG (its registry as the nodes
# see it, e.g. kind-registry-ztd-zt74:5000), HOST_REG (as this host sees it), CHAIN (stamp.sh's
# chain.yaml), ZTD_EVIDENCE_DIR (new, outside the repository), PRIVATE (new directory, 0700, outside
# the repository: generated passwords and the local CA key; never copied into evidence),
# PLAYWRIGHT_MODULE (path of the playwright package). Needs docker, kubectl, helm, jq, openssl,
# htpasswd, python3 (PyYAML), node.
# shellcheck disable=SC2034,SC2154 # application.sh reads what is set here and sets build_id
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
# shellcheck source=scripts/tools/pins.env disable=SC1091
. scripts/tools/pins.env
die() { echo "kind.sh: $*" >&2; exit 125; }
for v in KUBECONFIG CLUSTER REG HOST_REG CHAIN ZTD_EVIDENCE_DIR PRIVATE PLAYWRIGHT_MODULE; do [ -n "${!v:-}" ] || die "$v is required"; done
mkdir -p "$ZTD_EVIDENCE_DIR" "$PRIVATE"; chmod 700 "$PRIVATE"
EVID=$(cd "$ZTD_EVIDENCE_DIR" && pwd)
case $EVID/ in "$root"/*) die "the evidence directory is inside the repository";; esac
[ -z "$(ls -A "$EVID")" ] || die "$EVID is not empty"
k() { kubectl "$@"; }
step() { echo; echo "== $*"; date -u +"%Y-%m-%dT%H:%M:%SZ  $*" >> "$EVID/timeline.txt"; }
until_true() { local n=$1; shift; for _ in $(seq "$n"); do "$@" && return 0; sleep 2; done; return 1; }
m3=ztd-m3 obs=ztd-observability app=ztd-orce idns=ztd-identity
node=$CLUSTER-control-plane
ORCE_APP_IMAGE=docker.io/ecofacis/xfsc-orce:2.0.13
KEYCLOAK_IMAGE=$(sed -n 's/^  image: \(quay.io\/keycloak\/keycloak:.*\)$/\1/p' deployment/helm/facis-ztd-keycloak/values.yaml)
FRONT_IMAGE=docker.io/library/nginx:1.29-alpine
NODE_IMAGE=docker.io/library/node:22-alpine
origin=https://ui.zt74.test:8443 issuer=https://id.zt74.test:8443/realms/facis-ztd
{
  echo "commit: $(git rev-parse HEAD)$(git diff --quiet HEAD -- . || echo ' (with uncommitted changes)')"
  echo "cluster: $CLUSTER ($(k version -o json | jq -r .serverVersion.gitVersion)), kube-system uid $(k get ns kube-system -o jsonpath='{.metadata.uid}')"
  echo "otel collector: $OTEL_COLLECTOR_IMAGE"; echo "envoy: $ENVOY_IMAGE"; echo "application ORCE: $ORCE_APP_IMAGE"
  echo "keycloak: $KEYCLOAK_IMAGE"; echo "postgres: $POSTGRES_IMAGE"; echo "tls front: $FRONT_IMAGE"; echo "installer helper: $NODE_IMAGE"
} > "$EVID/run.txt"

step "cert-manager"
KUBE_CONTEXT=kind-$CLUSTER scripts/dev/kind-cert-manager-up.sh > "$EVID/cert-manager.txt" 2>&1 || die "cert-manager"

. scripts/verify-participant-browser/application.sh
feed_collector

step "A fresh Participant process and the producers' run IDs"
# hops FILE: the receivers' sidecar counters (reporter destination) of the Participant's two hops.
hops() {
  local receiver stats rows=""
  for receiver in ztd-connector ztd-guard; do
    # A failed or truncated scrape stops the run rather than reading as fewer requests. Envoy writes
    # its counters (istio_requests_total among them) before its gauges, so envoy_server_live ends them.
    stats=$(k -n $m3 exec "deploy/$receiver" -c istio-proxy -- pilot-agent request GET stats/prometheus 2>/dev/null) \
      || die "scrape of $receiver"
    grep -q '^envoy_server_live' <<<"$stats" || die "scrape of $receiver is incomplete"
    rows+=$(grep '^istio_requests_total{.*reporter="destination"' <<<"$stats" || true)$'\n'
  done
  grep . <<<"$rows" | jq -cR '. as $line | ([scan("([a-z_]+)=\"([^\"]*)\"") | {(.[0]): .[1]}] | add) as $l
    | {source: $l.source_principal, destination: $l.destination_principal, security: $l.connection_security_policy,
       response_code: $l.response_code, requests: ($line | split(" ") | last | tonumber)}' > "$1"
}
hops "$EVID/hops-before.jsonl"
old=$(k -n $m3 get pods -l app.kubernetes.io/instance=ztd-participant -o name)
k -n $m3 rollout restart deploy/ztd-participant >/dev/null
k -n $m3 rollout status deploy/ztd-participant --timeout=300s >/dev/null || die "participant restart"
# Until the old pod is gone, `logs deploy/...` may still read the old process.
for p in $old; do k -n $m3 wait --for=delete "$p" --timeout=180s >/dev/null 2>&1 || true; done
ready() { k -n $m3 exec operator -c curl -- curl -sS -m 10 http://ztd-participant:8085/state 2>/dev/null > "$EVID/state.json" && [ "$(jq -r .state "$EVID/state.json")" = ready ]; }
until_true 90 ready || die "the Participant did not bootstrap: $(jq -c '{state, lastErrorCode}' "$EVID/state.json" 2>/dev/null)"
# lines NAME: the IF-01 v2 lines of deploy/ztd-NAME (the application charts name their container ztd-NAME).
lines() {
  local c=$1; case $1 in participant|protected-resource) c=ztd-$1;; esac
  k -n $m3 logs "deploy/ztd-$1" -c "$c" 2>/dev/null | jq -cR 'fromjson? | select(.version? == 2 and .run_id? != null)'
}
run_of() { lines "$1" | jq -r .run_id | tail -1; }
participant_run=$(run_of participant) guard_run=$(run_of guard) policy_run=$(run_of policy-evaluator)
[[ $participant_run =~ ^participant-[ab]-[0-9a-f]{24}$ ]] || die "participant run id: $participant_run"
[ -n "$guard_run" ] && [ -n "$policy_run" ] || die "guard or policy run id missing"
sources=$(for p in participant guard policy-evaluator protected-resource; do lines $p; done | jq -r .source | sort -u | sed "s/\$/@$m3/" | paste -sd, -)
jq -n --arg p "$participant_run" --arg g "$guard_run" --arg pol "$policy_run" --arg s "$sources" \
  '{participant_run_id: $p, guard_run_id: $g, policy_run_id: $pol, approved_for_zone_b: ($s | split(","))}' > "$EVID/runs.json"

feed_bridge
trap '[ -z "${pf:-}" ] || kill "$pf" 2>/dev/null || true' EXIT
application

step "The scenario: one served request and one refused while the policy evaluator is away"
ask() { # ask NAME ID: one report through the Participant, from the operator pod (as participant.sh)
  k -n $m3 exec operator -c curl -- curl -sS -m 30 -i -X POST -H 'Content-Type: application/json' \
    --data "$(jq -nc --arg id "$2" '{requestId: $id, correlationId: $id, resource: "sample-report", action: "read"}')" \
    http://ztd-participant:8085/demo > "$EVID/$1.http" 2>/dev/null || true
  sed -n '1s/^HTTP\/[0-9.]* \([0-9]*\).*/\1/p' "$EVID/$1.http" | tr -d '\r'
}
served_id=$(openssl rand -hex 16) refused_id=$(openssl rand -hex 16)
echo "served $(ask served "$served_id") $served_id" >> "$EVID/requests.txt"
k -n $m3 scale deploy/ztd-policy-evaluator --replicas=0 >/dev/null
k -n $m3 wait --for=delete pod -l app.kubernetes.io/name=ztd-policy-evaluator --timeout=120s >/dev/null 2>&1 || true
echo "refused $(ask refused "$refused_id") $refused_id" >> "$EVID/requests.txt"
k -n $m3 scale deploy/ztd-policy-evaluator --replicas=1 >/dev/null
hops "$EVID/hops-after.jsonl"
jq --arg s "$served_id" --arg r "$refused_id" '. + {served_id: $s, refused_id: $r}' "$EVID/runs.json" > "$EVID/runs.tmp" && mv "$EVID/runs.tmp" "$EVID/runs.json"
in_entry() { k -n $obs exec entry-reader -- grep -q "$refused_id" /var/lib/ztd-logs/zone-b.jsonl 2>/dev/null; }
# (the log is read whole first: an early grep -q match under pipefail would fail the pipe)
forwarded() { local l; l=$(k -n $obs logs deploy/ztd-feed-bridge -c forwarder 2>/dev/null) || return 1; grep -F '"msg":"event forwarded"' <<<"$l" | grep -F "$refused_id" >/dev/null; }
until_true 60 in_entry || echo "the refused request is not in the entry's file yet" >> "$EVID/timeline.txt"
until_true 60 forwarded || echo "the forwarder has not logged the refused request yet" >> "$EVID/timeline.txt"
sleep 10

step "The browser: PKCE login as operator and observer, the Security feed"
PARTICIPANT_RUN=$participant_run GUARD_RUN=$guard_run SERVED_ID=$served_id REFUSED_ID=$refused_id ORIGIN=$origin OUT=$EVID \
  PERSONAS="$PRIVATE/personas.env" node scripts/verify-participant-browser/capture.mjs > "$EVID/capture.txt" 2>&1 \
  || echo "capture exit $?" >> "$EVID/capture.txt"

step "Records: producer lines, the entry's file, the forwarder, the bridge as the ORCE reads it"
for p in participant guard policy-evaluator protected-resource; do lines $p; done > "$EVID/producer.jsonl"
k -n $obs exec entry-reader -- cat /var/lib/ztd-logs/zone-b.jsonl > "$PRIVATE/zone-b.jsonl"
k -n $obs logs deploy/ztd-feed-bridge -c forwarder > "$EVID/forwarder.log" || die "reading the forwarder's log"
# The ORCE pod reads the bridge with the same base URL and CA as its flow.
k -n $app exec deploy/orce -- node -e '
  const https=require("https"),fs=require("fs"),ca=fs.readFileSync(process.env.FACIS_IF01_CA_FILE,"utf8");
  const u=process.env.FACIS_IF01_BASE_URL+"/v2/events?run_id="+process.env.FACIS_IF01_PARTICIPANT_RUN_ID+"&from_seq=0";
  const r=https.get(u,{ca},res=>{let b="";res.setEncoding("utf8");res.on("data",d=>{b+=d;});setTimeout(()=>{console.log(b);process.exit(0);},4000);});' \
  | sed -n 's/^data: //p' > "$EVID/bridge-events.jsonl"
# The forwarder's receipt: its checkpoint (the entry file's inode, first-line digest and the offset
# after the last record line it posted), read from its pod's emptyDir on the kind node.
bridge_uid=$(k -n $obs get pods -l app.kubernetes.io/name=ztd-feed-bridge -o jsonpath='{.items[0].metadata.uid}')
docker exec "$node" cat "/var/lib/kubelet/pods/$bridge_uid/volumes/kubernetes.io~empty-dir/checkpoint/checkpoint.json" \
  > "$EVID/forwarder-checkpoint.json" 2>/dev/null || true
k -n $obs exec entry-reader -- stat -c '{"inode": %i}' /var/lib/ztd-logs/zone-b.jsonl > "$EVID/entry-file.json" 2>/dev/null || true
status=0
python3 scripts/verify-participant-browser/crosswalk.py "$EVID" "$PRIVATE/zone-b.jsonl" "$participant_run" "$served_id" "$refused_id" "$build_id" \
  > "$EVID/verdict.txt" || status=$?
step "done ($status failed checks)"
exit $status
