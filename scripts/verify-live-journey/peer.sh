# shellcheck shell=bash
# shellcheck disable=SC2034,SC2154 # zone.sh sets the names read here and reads the ones set here
# The two-zone half of zone.sh, sourced by it when JOURNEY_PAIR is set (two-zones.sh). Everything stays in
# zone A but the start of the report: the runner's POST /demo is handed to zone B's caller
# (report-from-peer.mjs), which sends it through its zone gateway and the attested channel to zone A's entry
# and the Participant. Sourcing it sets the path up; peer_feed, peer_drain,
# peer_logs and peer_checks are called by zone.sh.
stamped() { raw "$@" | jq -cR 'capture("^[^ ]+ (?<line>.*)$") | .line | fromjson? | objects'; }   # the JSON records of raw

step "Two zones: the channel's record, zone B's short connections, the entry to the Participant, the report from zone B"
helm upgrade ztd-atls-gateway deployment/helm/atls-gateway -n $data --reuse-values --set feedSource=gateway-a --wait --timeout 5m > "$EVID/gateway.txt" 2>&1 || die "zone A's gateway: $(tail -2 "$EVID/gateway.txt")"
# The setting a zone uses so that each run opens its own channel (docs/scenarios.md).
helm --kubeconfig "$pair/atls-gateway/kubeconfig-b" upgrade ztd-connector-gateway deployment/helm/connector-gateway -n ztd-m3-b --reuse-values \
  --set egress.peer.maxConnectionDuration=5s --wait --timeout 5m > "$EVID/peer-gateway.txt" 2>&1 || die "zone B's zone gateway: $(tail -2 "$EVID/peer-gateway.txt")"
since=$(date -u +%FT%TZ)
helm upgrade ztd-edge deployment/helm/connector-gateway -n $data -f "$pair/b-a/ztd-edge-values.yaml" \
  --set "ingress.upstream.port=$(ka get service ztd-participant -o jsonpath='{.spec.ports[0].port}')" --wait --timeout 5m > "$EVID/entry.txt" 2>&1 || die "zone A's entry: $(tail -2 "$EVID/entry.txt")"
listed() { stamped ka app.kubernetes.io/name=ztd-edge admit-peers 2>/dev/null | jq -se 'any(.msg? == "trust-list refresh" and .outcome? == "verified")' >/dev/null; }
until_true 90 listed || die "zone A's entry holds no verified trust list"
ka create configmap report-from-peer --from-file=scripts/verify-live-journey/report-from-peer.mjs --dry-run=client -o yaml | k apply -f - >/dev/null
ka get deploy scenario-hooks -o json | jq .spec.template > "$PRIVATE/runner-template.json"
adapter_changed=yes
ka patch deploy scenario-hooks --type strategic -p "$(jq -nc --arg image "$NODE_IMAGE" --arg participant "$(jq -r '[.spec.containers[].env[]? | select(.name == "SCENARIO_HOOKS_PARTICIPANT_URL")][0].value' "$PRIVATE/runner-template.json")" \
  --arg runner "$(jq -r '[.spec.containers[] | select(any(.env[]?; .name == "SCENARIO_HOOKS_PARTICIPANT_URL"))][0].name' "$PRIVATE/runner-template.json")" '{spec: {template: {spec: {
    containers: [{name: $runner, env: [{name: "SCENARIO_HOOKS_PARTICIPANT_URL", value: "http://127.0.0.1:8086"}]},
      {name: "report-from-peer", image: $image, command: ["node", "/app/report-from-peer.mjs"], env: [{name: "PARTICIPANT", value: $participant}],
       volumeMounts: [{name: "report-from-peer", mountPath: "/app", readOnly: true}],
       securityContext: {runAsNonRoot: true, runAsUser: 65532, allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: ["ALL"]}, seccompProfile: {type: "RuntimeDefault"}}}],
    volumes: [{name: "report-from-peer", configMap: {name: "report-from-peer"}}]}}}}')" >/dev/null || die "the runner's report adapter"
ka rollout status deploy/scenario-hooks --timeout=240s >/dev/null || die "the runner with its report adapter"
until_true 60 one_runner || die "the runner's old pod is still there"

# Zone B's caller sends each report the runner asks for, once, and its answer goes back.
: > "$EVID/peer-reports.jsonl"
send_reports() {
  local request id sent answer status
  kubectl --context "$ctx" -n $data port-forward deploy/scenario-hooks 18087:8087 > "$PRIVATE/peer-forward.log" 2>&1 & local forward=$!
  trap 'kill $forward 2>/dev/null' EXIT; trap 'exit 0' TERM
  while sleep 0.3; do
    request=$(curl -s -m 5 http://127.0.0.1:18087/pending) && [ -n "$request" ] || continue
    id=$(jq -r .id <<<"$request") sent=$(vm_now)
    answer=$(jq -j .body <<<"$request" | kb exec -i deploy/ztd-backend -c caller -- curl -s -m 25 -w '\n%{http_code}' -X POST -H 'Content-Type: application/json' \
      -H "X-Request-ID: $id" -H "X-Correlation-ID: $id" --data-binary @- http://ztd-connector-gateway:8080/demo) || true
    status=${answer##*$'\n'}; [[ $status =~ ^[2-5][0-9][0-9]$ ]] || status=502
    jq -nc --arg id "$id" --arg sent "$sent" --arg answered "$(vm_now)" --argjson status "$status" '{id: $id, sent: $sent, answered: $answered, status: $status}' >> "$EVID/peer-reports.jsonl"
    jq -nc --arg id "$id" --argjson status "$status" --arg body "${answer%$'\n'*}" '{id: $id, status: $status, body: ($body | fromjson? // {error: "no JSON"})}' \
      | curl -s -m 5 -o /dev/null -X POST --data-binary @- http://127.0.0.1:18087/answer || true
  done
}
send_reports & peer_loop=$!

peer_feed() {
  gateway_peer=spiffe://zone-b/gateway
  # Its first channel, the first report's, named the gateway's run.
  gateway_run=$(stamped ka app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=ingress atls-gateway | jq -r 'select(.version? == 2 and .source? == "gateway-a") | .run_id' | tail -1)
  [ -n "$gateway_run" ] || die "zone A's receiving gateway reported no channel to the feed"
  sources=$sources,gateway-a@$data
}

# Zone B's attested gateway replaced, as scripts/verify-common-path does it: its channels are cut, and the
# first one it opens from here on is the run's report's.
peer_drain() {
  local old; old=$(kb get pods -l app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=egress -o name)
  # shellcheck disable=SC2086 # one name per word
  kb rollout restart deploy/ztd-atls-gateway-egress >/dev/null && kb rollout status deploy/ztd-atls-gateway-egress --timeout=300s >/dev/null \
    && kb wait --for=delete $old --timeout=120s >/dev/null || die "zone B's attested gateway was not replaced"
  sleep 5
}
peer_logs() {
  raw kb app.kubernetes.io/name=ztd-connector-gateway envoy > "$RAW/b-gateway" && raw ka app.kubernetes.io/name=ztd-edge envoy > "$RAW/a-entry" \
    && raw kb app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=egress atls-gateway > "$RAW/b-channel" \
    && raw ka app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=ingress atls-gateway > "$RAW/a-channel"
}
peer_checks() {
  [ "$(states run)" = "passed passed passed passed passed passed passed" ] && [ "$(jq -r .run.result "$EVID/run.json")" = passed ] \
    && pass "2 the run passed its seven steps" || fail "2 the run: $(states run), $(jq -r .run.result "$EVID/run.json")"
  check "3 the browser shows the seven steps, the channel as passed" jq -e '(.operator | length) == 7 and (.operator[4] | test("Attested channel Passed"))' "$EVID/run.json"
}
