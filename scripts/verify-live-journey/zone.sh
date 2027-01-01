#!/usr/bin/env bash
# The live journey on one zone (docs/scenarios.md): an operator starts it in the browser, the application
# ORCE has the scenario runner make the calls, and the security feed shows the guard's decision. It runs
# inside scripts/verify-revocation-route/verify.sh (ROUTE_JOURNEY=1), on the zone that script laid out,
# switched to live revocation and reset:
#
#   PLAYWRIGHT_MODULE=<playwright package> ROUTE_JOURNEY=1 scripts/verify-revocation-route/verify.sh --out DIR
#
# One zone has no attested channel, so step 5 must end Unknown and the run must not pass. The guard
# is named guard-b for the run, as the journey expects zone B's, and put back after it.
#
# The report must go out with the token the run acquired, of the route participant-reader. The zone as
# installed uses another route's for the report: for the run the guard maps report:summary to
# participant-reader and the store admits the guard on it. Here that route carries report:summary too, so
# the caller gets no more than its own token does; zone A's carries report:read, so not this mapping there.
#
# Real here: the runner and every service it calls, the guard's log through the node collector, the
# entry, the forwarder and the bridge, Keycloak, the ORCE image of the demonstrator with this tree's
# flows, and the settings block of docs/ztd-runtime-setup.md. kind's own: the local CA, the names
# ui.zt74.test and id.zt74.test, and the runner opened to the cluster's pod range.
#
# With JOURNEY_PAIR the same journey runs on two zones and must pass its seven steps (two-zones.sh).
#
# Environment: KUBECONFIG, CLUSTER, REG, HOST_REG, TRUST_DOMAIN, RUNNER_CERT, RUNNER_BEARER_FILE,
# RUNNER_GENERATION (the newest the runner saw), ZTD_EVIDENCE_DIR (new, outside the repository), PRIVATE
# (0700, never copied into evidence), PLAYWRIGHT_MODULE. Exit: 0 when every check passed.
# shellcheck disable=SC2015,SC2034 # pass and fail never fail; application.sh reads what is set here
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
# shellcheck source=scripts/tools/pins.env disable=SC1091
. scripts/tools/pins.env
die() { echo "zone.sh: $*" >&2; exit 125; }
for v in KUBECONFIG CLUSTER REG HOST_REG TRUST_DOMAIN RUNNER_CERT RUNNER_BEARER_FILE RUNNER_GENERATION ZTD_EVIDENCE_DIR PRIVATE PLAYWRIGHT_MODULE; do
  [ -n "${!v:-}" ] || die "$v is required"
done
for tool in docker kubectl helm jq openssl htpasswd node python3; do command -v "$tool" >/dev/null || die "$tool is required"; done
mkdir -p "$ZTD_EVIDENCE_DIR" "$PRIVATE"; chmod 700 "$PRIVATE"
EVID=$(cd "$ZTD_EVIDENCE_DIR" && pwd)
case $EVID/ in "$root"/*) die "the evidence directory is inside the repository";; esac
[ -z "$(ls -A "$EVID")" ] || die "$EVID is not empty"
ctx=kind-$CLUSTER data=ztd-data mgmt=ztd-mgmt obs=journey-observability app=journey-orce idns=ztd-identity
node=$CLUSTER-control-plane
# JOURNEY_PAIR (two-zones.sh): the run of scripts/verify-connector-channel/kind.sh whose zone A this is. Its
# pods run on the worker, and the guard, the feed and the channel's record are zone A's own.
pair=${JOURNEY_PAIR:-} z=b
[ -z "$pair" ] || { node=$CLUSTER-worker z=a; }
feed_zone=zone-$z
kb() { kubectl --kubeconfig "$pair/atls-gateway/kubeconfig-b" -n ztd-m3-b "$@"; }
ORCE_APP_IMAGE=docker.io/ecofacis/xfsc-orce:2.0.13
KEYCLOAK_IMAGE=$(sed -n 's/^  image: \(quay.io\/keycloak\/keycloak:.*\)$/\1/p' deployment/helm/facis-ztd-keycloak/values.yaml)
FRONT_IMAGE=docker.io/library/nginx:1.29-alpine NODE_IMAGE=docker.io/library/node:22-alpine
origin=https://ui.zt74.test:8443 issuer=https://id.zt74.test:8443/realms/facis-ztd
k() { kubectl --context "$ctx" "$@"; }
step() { echo; echo "== $*"; date -u +"%Y-%m-%dT%H:%M:%SZ  $*" >> "$EVID/timeline.txt"; }
until_true() { local n=$1; shift; for _ in $(seq "$n"); do "$@" && return 0; sleep 2; done; return 1; }
failed=0
pass() { echo "PASS  $*" | tee -a "$EVID/verdict.txt"; }
fail() { echo "FAIL  $*" | tee -a "$EVID/verdict.txt"; failed=1; }
# shellcheck source=scripts/verify-participant-browser/application.sh
. scripts/verify-participant-browser/application.sh
kubectl config use-context "$ctx" >/dev/null   # application.sh's helm and port-forward use the current one

step "The guard named for zone B, the runner opened to the cluster's pods"
# One handler for every way out: it undoes only what this run had changed by then.
guard_changed="" runner_changed="" store_changed="" adapter_changed="" pf="" peer_loop=""
acquisition=ztd-token-store-acquisition
# The guard and the evaluator read their configuration at start, and their charts do not restart them for it.
restart_guard() {
  local d old
  for d in ztd-guard ztd-policy-evaluator; do
    old=$(k -n $data get pods -l "app.kubernetes.io/name=$d" -o name)
    # shellcheck disable=SC2086 # one name per word
    k -n $data rollout restart "deploy/$d" >/dev/null && k -n $data rollout status "deploy/$d" --timeout=240s >/dev/null \
      && k -n $data wait --for=delete $old --timeout=120s >/dev/null || return 1
  done
}
one_runner() { [ "$(k -n $data get pods -l app.kubernetes.io/name=scenario-hooks -o name | wc -l | tr -d ' ')" = 1 ]; }
store_routes() { # FILE: the store's acquisition, and its pods replaced by ones that read it
  # shellcheck disable=SC2086 # one name per word
  local old; old=$(k -n $data get pods -l app.kubernetes.io/name=ztd-token-store,app.kubernetes.io/component=server -o name)
  k -n $data patch configmap $acquisition --type merge -p "$(jq -Rs '{data: {"acquisition.json": .}}' "$1")" >/dev/null \
    && k -n $data rollout restart deploy/ztd-token-store >/dev/null && k -n $data rollout status deploy/ztd-token-store --timeout=240s >/dev/null \
    && k -n $data wait --for=delete $old --timeout=120s >/dev/null
}
restore() {
  [ -z "$pf" ] || kill "$pf" 2>/dev/null || true
  [ -z "$peer_loop" ] || kill "$peer_loop" 2>/dev/null || true
  k -n $data delete networkpolicy journey-orce-to-runner --ignore-not-found >/dev/null || echo "the policy journey-orce-to-runner is still there" >&2
  [ -z "$guard_changed" ] || { helm rollback ztd-guard "$guard_changed" -n $data --wait --timeout 5m >/dev/null && restart_guard; } || echo "the guard was not put back" >&2
  [ -z "$store_changed" ] || store_routes "$PRIVATE/acquisition-before.json" || echo "the store's routes were not put back" >&2
  # A rollback leaves a container it never rendered: the pod's own template goes back first.
  [ -z "$adapter_changed" ] || k -n $data get deploy scenario-hooks -o json | jq --slurpfile t "$PRIVATE/runner-template.json" '.spec.template = $t[0]' | k replace -f - >/dev/null || echo "the runner's pod was not put back" >&2
  [ -z "$runner_changed" ] || helm rollback ztd-scenario-hooks "$runner_changed" -n $data >/dev/null || echo "the runner was not put back" >&2
}
revision() { helm history "$1" -n $data -o json | jq -er '[.[] | select(.status == "deployed")] | last | .revision'; }
trap restore EXIT
k -n $data get configmap $acquisition -o json | jq -j '.data["acquisition.json"]' > "$PRIVATE/acquisition-before.json" || die "the store's routes"
k -n $data get configmap "$(helm get values ztd-connector -n $data -a -o json | jq -r .verifiedPresentation.existingConfigMap)" -o json | jq -r '.data["scope-map.json"]' > "$EVID/scope-map.json" || die "the connector's scope map"
jq -e '[.. | objects | select(.role? == "participant" and .entitlement? == "read") | .scopes] == [["report:summary"]]' "$EVID/scope-map.json" >/dev/null || die "the route participant-reader does not carry report:summary alone"
jq '(.routes[] | select(.name == "report-summary") | {callers, methods, target_prefix}) as $guard
  | (.routes[] | select(.name == "participant-reader")) += $guard' "$PRIVATE/acquisition-before.json" > "$EVID/acquisition.json" || die "the store's routes"
reader=$(jq -er '.routes[] | select(.name == "participant-reader" and (.callers | length) == 1) | .client_id' "$EVID/acquisition.json") || die "the route participant-reader"
store_changed=yes
store_routes "$EVID/acquisition.json" || die "the store with the guard on the route participant-reader"
guard_changed=$(revision ztd-guard) || die "the guard's revision"
helm upgrade ztd-guard deployment/helm/guard -n $data --reuse-values --set zone=$z \
  --set-json 'config.scope_tenants={"report:read":"report-read","report:summary":"participant-reader"}' --wait --timeout 5m > "$EVID/guard.txt" 2>&1 || die "guard: $(tail -2 "$EVID/guard.txt")"
pods=$(k get node "$node" -o jsonpath='{.spec.podCIDR}')
runner_changed=$(revision ztd-scenario-hooks) || die "the runner's revision"
helm upgrade ztd-scenario-hooks deployment/helm/scenario-hooks -n $data --reuse-values --set-json "service.sourceRanges=[\"$pods\"]" > "$EVID/runner.txt" 2>&1 || die "runner: $(tail -2 "$EVID/runner.txt")"
# The CNI does not match a pod by an ipBlock, and this ORCE is a pod: the zone's comes from outside. A
# policy of this run admits it; the runner's own source rule stays as the chart renders it.
k apply -f - >/dev/null <<EOF
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: journey-orce-to-runner, namespace: $data}
spec:
  podSelector: {matchLabels: {app.kubernetes.io/name: scenario-hooks}}
  policyTypes: [Ingress]
  ingress:
    - from: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: $app}}, podSelector: {matchLabels: {app.kubernetes.io/name: orce}}}]
      ports: [{port: 8443, protocol: TCP}]
EOF
restart_guard || die "the guard"
k -n $data rollout status deploy/scenario-hooks --timeout=240s >/dev/null || die "scenario-hooks"
# The newest pod's run ID: `logs deploy/...` may still read the one being replaced.
run_of() { # DEPLOYMENT NAME: the run ID in the log of its only pod
  local pod; pod=$(k -n $data get pods -l "app.kubernetes.io/name=$1" --field-selector=status.phase=Running -o json \
    | jq -r '[.items[] | select(.metadata.deletionTimestamp == null)] | sort_by(.metadata.creationTimestamp) | last | .metadata.name')
  k -n $data logs "$pod" --all-containers 2>/dev/null | jq -rR --arg s "$2" 'fromjson? | objects | select(.version? == 2 and .source? == $s) | .run_id' | tail -1
}
# A producer names its run in its first event, so one report through the runner comes first.
ask_runner() { # STEP ID
  printf 'header = "Authorization: Bearer %s"\n' "$(cat "$RUNNER_BEARER_FILE")" > "$PRIVATE/curl.cfg"
  curl -sS -m 60 -K "$PRIVATE/curl.cfg" --cacert "$RUNNER_CERT" -X POST -H 'Content-Type: application/json' \
    --data "$(jq -nc --arg id "$2" --argjson g "$RUNNER_GENERATION" '{requestId: $id, scenarioId: "kind-journey", generation: $g, operator: {preferredUsername: "kind-operator", subject: "kind-operator-sub"}}')" \
    "https://localhost:18443/steps/$1"
}
[ -z "$pair" ] || . scripts/verify-live-journey/peer.sh
kubectl --context "$ctx" -n $data port-forward deploy/scenario-hooks 18443:8443 > "$PRIVATE/runner-forward.log" 2>&1 & pf=$!
until_true 15 curl -sk -o /dev/null https://127.0.0.1:18443/ || die "the runner is not reachable"
ask_runner read-report "journey-first-$(openssl rand -hex 4)" > "$EVID/first-report.json" || die "the first report"
jq -e '.value.outcome == "success"' "$EVID/first-report.json" >/dev/null || die "the first report: $(head -c 300 "$EVID/first-report.json")"
kill "$pf" 2>/dev/null || true; pf=""
sleep 2
guard_run=$(run_of ztd-guard guard-$z) policy_run=$(run_of ztd-policy-evaluator policy-$z) participant_run=""
[ -n "$guard_run" ] && [ -n "$policy_run" ] || die "guard run '$guard_run' or policy run '$policy_run' is missing"
sources=guard-$z@$data,policy-$z@$data
gateway_peer=spiffe://zone-b.test/ns/$data/sa/connector-gateway gateway_run=""
[ -z "$pair" ] || peer_feed

step "cert-manager, when the zone has none"
k get crd certificates.cert-manager.io >/dev/null 2>&1 || KUBE_CONTEXT=$ctx scripts/dev/kind-cert-manager-up.sh > "$EVID/cert-manager.txt" 2>&1 || die "cert-manager"
ZTD_EVIDENCE_DIR="$EVID/chain" scripts/verify-if01-central-feed/stamp.sh > "$EVID/stamp.txt" 2>&1 || die "the collector chain: $(tail -2 "$EVID/stamp.txt")"
CHAIN=$EVID/chain/chain.yaml
feed_collector
feed_bridge

step "The ORCE's live settings: the block of docs/ztd-runtime-setup.md, the modules, the bearer and the state"
orce_settings=$PRIVATE/live-settings.js orce_ca=$RUNNER_CERT
awk '/^```js$/ {on=1; next} /^```$/ {on=0} on' docs/ztd-runtime-setup.md > "$orce_settings"
grep -q 'createRuntime.forRunner' "$orce_settings" || die "docs/ztd-runtime-setup.md has no settings block"
k create ns $app --dry-run=client -o yaml | k apply -f - >/dev/null
k -n $app create configmap runner-modules --from-file=flows/demonstrator/scenario-runtime.cjs --from-file=flows/demonstrator/scenario-step-client.mjs \
  --from-file=flows/demonstrator/scenario-audit.cjs --dry-run=client -o yaml | k apply -f - >/dev/null
k -n $app create secret generic runner-bearer --from-file=token="$RUNNER_BEARER_FILE" --dry-run=client -o yaml | k apply -f - >/dev/null
docker exec "$node" sh -c "mkdir -p /var/lib/journey-state && cd /var/lib/journey-state && echo $RUNNER_GENERATION > recovery.json.generation && : > audit.jsonl && chmod 600 audit.jsonl recovery.json.generation && chown -R 0:0 ."   # the ORCE's user: the audit file must be its own
caller=spiffe://$TRUST_DOMAIN/ns/$data/sa/ztd-participant
orce_env="            - {name: FACIS_SCENARIO_MODE, value: live}
            - {name: FACIS_RUNNER_URL, value: \"https://scenario-hooks.$data.svc\"}
            - {name: FACIS_RUNNER_TOKEN_FILE, value: /run/secrets/scenario-runner/token}
            - {name: FACIS_RUNNER_RECOVERY_FILE, value: /var/lib/application/scenario/recovery.json}
            - {name: FACIS_SCENARIO_AUDIT_FILE, value: /var/lib/application/scenario/audit.jsonl}
            - {name: FACIS_LIVE_GATEWAY_PEER, value: \"$gateway_peer\"}
            - {name: FACIS_LIVE_GUARD_SOURCE, value: guard-$z}
            - {name: FACIS_IF01_GATEWAY_RUN_ID, value: \"$gateway_run\"}
            - {name: FACIS_LIVE_GUARD_CALLER, value: \"$caller\"}"
orce_mounts="            - {name: modules, mountPath: /opt/facis/runtime, readOnly: true}
            - {name: bearer, mountPath: /run/secrets/scenario-runner, readOnly: true}
            - {name: state, mountPath: /var/lib/application/scenario}"
orce_volumes="        - {name: modules, configMap: {name: runner-modules}}
        - {name: bearer, secret: {secretName: runner-bearer}}
        - {name: state, hostPath: {path: /var/lib/journey-state}}"
application

step "The browser: reset, run, revoke, run again, reset, and the observer"
since=$(date -u +%FT%TZ)
ORIGIN=$origin OUT=$EVID PERSONAS="$PRIVATE/personas.env" node scripts/verify-live-journey/journey.mjs > "$EVID/browser.txt" 2>&1 \
  || die "the browser: $(tail -5 "$EVID/browser.txt")"

step "Checks"
for d in ztd-guard ztd-token-store ztd-participant ztd-protected-resource; do
  k -n $data logs "deploy/$d" --all-containers --since-time="$since" 2>/dev/null | jq -cR 'fromjson? | objects' > "$PRIVATE/$d.jsonl" || die "the log of $d"
done
k -n $mgmt logs deploy/seed-credential -c rotation --since-time="$since" 2>/dev/null | jq -cR 'fromjson? | select(.msg == "credential rotated")' > "$EVID/rotation.jsonl" || true
docker exec "$node" cat /var/lib/journey-state/audit.jsonl > "$EVID/audit.jsonl"
id=$(jq -r '.run.runId' "$EVID/run.json") again=$(jq -r '.run.runId' "$EVID/run-revoked.json")
states() { jq -r '[.run.steps[].state] | join(" ")' "$EVID/$1.json"; }
check() { local label=$1; shift; if "$@" >/dev/null 2>&1; then pass "$label"; else fail "$label"; fi; }
check "1 the operator's reset in the browser restored the baseline" jq -e '.status == 200' "$EVID/reset.json"
if [ -n "$pair" ]; then peer_checks; else
[ "$(states run)" = "passed passed passed passed unknown passed passed" ] && [ "$(jq -r .run.result "$EVID/run.json")" = unconfirmed ] \
  && pass "2 the run passed every step but the channel, which is Unknown on one zone, so the run is not confirmed" || fail "2 the run: $(states run), $(jq -r .run.result "$EVID/run.json")"
check "3 the browser shows the seven steps, the channel as Unknown" jq -e '(.operator | length) == 7 and (.operator[4] | test("Attested channel Unknown"))' "$EVID/run.json"
fi
check "4 the new credential's record names the run" jq -se --arg id "$id-rotate-credential" 'any(.request_id == $id)' "$EVID/rotation.jsonl"
for d in ztd-participant ztd-protected-resource; do check "5 the record of $d names the run's report call" grep -qF "\"$id-read-report\"" "$PRIVATE/$d.jsonl"; done
event=$(jq -r '.run.steps[5].requestId' "$EVID/run.json")
jq -c --arg e "$event" 'select(.kind? == "decision" and (.run_id + "/" + (.seq | tostring)) == $e)' "$PRIVATE/ztd-guard.jsonl" > "$EVID/decision.json" || true
check "6 the decision shown is the guard's own event: allowed, for the Participant" jq -e --arg c "$caller" '.payload.state == "allowed" and .payload.caller_spiffe_id == $c' "$EVID/decision.json"
token=$(jq -r --arg id "$id-acquire-route" 'select(.msg? == "explicit acquisition activated") | select(any(.[]; . == $id)) | .token_id' "$PRIVATE/ztd-token-store.jsonl" | tail -1)
jq -c 'select(.token_id?) | {time, msg, route, token_id}' "$PRIVATE/ztd-token-store.jsonl" > "$EVID/token.jsonl" || true
# The store writes two records for an acquisition alone: only its substitution, after them, is a use.
[ -n "$token" ] && jq -se --arg t "$token" '(map(.msg == "explicit acquisition activated" and .token_id == $t) | index(true)) as $i
    | $i != null and ([.[$i:][] | select(.msg == "upstream token substituted")] | first | .token_id == $t)' "$EVID/token.jsonl" >/dev/null \
  && pass "7 the token acquired in the run is the one the store then put on the report's call (its first substitution after the acquisition, the same token_id)" \
  || fail "7 the token '$token' acquired in the run is not the one substituted next: $(jq -sc '[.[] | select(.msg == "upstream token substituted") | .token_id]' "$EVID/token.jsonl")"
jq -c --arg id "$id-read-report" 'select(any(.[]; . == $id))' "$PRIVATE/ztd-protected-resource.jsonl" > "$EVID/resource.jsonl" || true
check "7 the resource verified that route's token for the report: its client, not the Participant's own" jq -se --arg c "$reader" 'any(.client_id? == $c)' "$EVID/resource.jsonl"
[ "$(states run-revoked)" = "passed passed failed not_run not_run not_run not_run" ] && [ "$(jq -r '.run | .result + " " + .steps[2].reason' "$EVID/run-revoked.json")" = "refused CRED-REVOKED" ] \
  && pass "8 after the revocation the run stops at the presentation with CRED-REVOKED" || fail "8 the run after the revocation: $(states run-revoked), $(jq -c '.run | [.result, .steps[2].reason]' "$EVID/run-revoked.json")"
if grep -qF "$again-acquire-route" "$PRIVATE/ztd-token-store.jsonl" || grep -qF "$again-read-report" "$PRIVATE/ztd-participant.jsonl" "$PRIVATE/ztd-protected-resource.jsonl"; then
  fail "9 a service saw a token or report call of the refused run"; else pass "9 no token or report call of the refused run reached a service"; fi
check "10 the observer sees the run and cannot start it: no usable button, and 403 when asked directly" jq -e '(.steps | length) == 7 and .runButton != "enabled" and .direct == [403, "UI-NOT-AUTHORISED"]' "$EVID/observer.json"
check "10 at a phone's width the seven steps fit the page, without a sideways scroll" jq -e '.count == 7 and .steps > 0 and .steps <= .width and .page <= .width' "$EVID/narrow.json"
check "11 the audit record holds both runs" jq -se --arg a "$id" --arg b "$again" '[.. | .runId? // empty] | (index($a) != null) and (index($b) != null)' "$EVID/audit.jsonl"
check "12 a last reset restored the baseline" jq -e '.status == 200' "$EVID/reset-after.json"
# An opaque token has no form to search for: the runner's own answers leave tokens out (its tests).
leak=""
while IFS= read -r value; do [ ${#value} -lt 16 ] || ! grep -rqF -- "$value" "$EVID" || leak=yes; done < <(cut -d= -f2- "$PRIVATE/personas.env"; cat "$RUNNER_BEARER_FILE"; echo)
if [ -n "$leak" ] || grep -rqE 'eyJ[A-Za-z0-9_-]{20,}|PRIVATE KEY' "$EVID"; then fail "13 a record holds a password of the run, the runner's bearer, a JWT or a private key"; else pass "13 no record holds a password of the run, the runner's bearer, a JWT or a private key"; fi
step "done"
exit "$failed"
