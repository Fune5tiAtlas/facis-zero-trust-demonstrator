# shellcheck shell=bash
# shellcheck disable=SC2034,SC2154 # zone.sh sets the names read here and reads the ones set here
# The two-zone half of zone.sh, sourced by it when JOURNEY_PAIR is set (two-zones.sh). Everything stays in
# zone A but the start of the report: the runner's POST /demo is handed to zone B's caller
# (report-from-peer.mjs), which sends it through its zone gateway and the attested channel to zone A's entry
# and the Participant. Sourcing it sets the path up; peer_feed and peer_checks are called by zone.sh.
vm_now() { docker exec "$node" date -u +%Y-%m-%dT%H:%M:%S.%NZ; }   # the clock every pod of both zones reads
stamped() { # KUBECTL-FUNCTION... SELECTOR CONTAINER: its JSON records since $since, ts from the node
  local raw n=$#; local container=${!n} sel_i=$((n - 1)); local selector=${!sel_i}
  raw=$("${@:1:n-2}" logs -l "$selector" -c "$container" --since-time="$since" --tail=-1 --timestamps) || return 1
  jq -cR 'capture("^(?<at>[^ ]+) (?<line>.*)$") | .at as $at | (.line | fromjson? | objects) | {ts: $at} + .' <<<"$raw"
}
ka() { k -n $data "$@"; }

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

peer_checks() {
  sleep 12   # Envoy writes its access log every 10 s
  local report sent answered d binding event
  stamped kb app.kubernetes.io/name=ztd-connector-gateway envoy > "$PRIVATE/b-gateway.jsonl" && stamped ka app.kubernetes.io/name=ztd-edge envoy > "$PRIVATE/a-entry.jsonl" \
    && stamped kb app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=egress atls-gateway > "$PRIVATE/b-channel.jsonl" \
    && stamped ka app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=ingress atls-gateway > "$PRIVATE/a-channel.jsonl" || { fail "2 a gateway's log could not be read"; return 0; }
  [ "$(states run)" = "passed passed passed passed passed passed passed" ] && [ "$(jq -r .run.result "$EVID/run.json")" = passed ] \
    && pass "2 the run passed its seven steps" || fail "2 the run: $(states run), $(jq -r .run.result "$EVID/run.json")"
  check "3 the browser shows the seven steps, the channel as passed" jq -e '(.operator | length) == 7 and (.operator[4] | test("Attested channel Passed"))' "$EVID/run.json"
  report=$(jq -c --arg id "$id-read-report" 'select(.id == $id)' "$EVID/peer-reports.jsonl")
  [ "$(grep -c . <<<"$report")" = 1 ] && [ "$(jq -r .status <<<"$report")" = 200 ] || { fail "P1 zone B sent the run's report once and was answered 200: '$report'"; return 0; }
  sent=$(jq -r .sent <<<"$report") answered=$(jq -r .answered <<<"$report")
  during() { jq -c --arg from "$sent" --arg to "$answered" "select(.ts >= \$from and .ts <= \$to) | $1" "$2"; }   # both in UTC with nanoseconds
  jq -c --arg id "$id-read-report" 'select(any(.[]; . == $id))' "$PRIVATE/b-gateway.jsonl" > "$EVID/b-gateway.jsonl"
  check "P1 zone B's caller sent the run's report once, through its zone gateway, and was answered 200" jq -se 'length == 1 and .[0].path == "/demo" and .[0].status == 200' "$EVID/b-gateway.jsonl"
  during 'select(.decision? == "established") | {ts, role, decision, reason, peer, binding}' "$PRIVATE/b-channel.jsonl" > "$EVID/b-channel.jsonl"
  during 'select(.decision? == "established") | {ts, role, decision, reason, peer, binding}' "$PRIVATE/a-channel.jsonl" > "$EVID/a-channel.jsonl"
  binding=$(jq -r .binding "$EVID/a-channel.jsonl" | head -1)
  # A kept channel beside an unrelated new one would pass if one of several were enough: exactly one each.
  check "P2 while the report was out exactly one channel was opened, mutually attested, with one binding in both zones' records" \
    jq -se --slurpfile b "$EVID/b-channel.jsonl" 'length == 1 and ($b | length) == 1 and .[0].binding == $b[0].binding and (.[0].binding | length) == 64
      and .[0].reason == "mutual_attestation" and $b[0].reason == "mutual_attestation" and .[0].peer == "spiffe://zone-b/gateway" and $b[0].peer == "spiffe://zone-a/gateway"' "$EVID/a-channel.jsonl"
  event=$(jq -r '.run.steps[4].requestId' "$EVID/run.json") d=$(printf '%s' "$binding" | xxd -r -p | openssl dgst -sha256 -r | cut -d' ' -f1)
  jq -c --arg e "$event" 'select(.kind? == "channel_state" and (.run_id + "/" + (.seq | tostring)) == $e)' "$PRIVATE/a-channel.jsonl" > "$EVID/channel-event.json"
  check "P3 the channel the run shows is that one: zone A's own event, with the digest of the same binding" \
    jq -se --arg d "binding_sha256=$d peer=spiffe://zone-b/gateway" 'length == 1 and .[0].payload.state == "attested" and .[0].payload.detail == $d' "$EVID/channel-event.json"
  # The entry names requests itself: the only report it served in that time.
  jq -c --arg from "${sent:0:23}" --arg to "${answered:0:23}" 'select(.path? == "/demo" and (.time // .ts)[0:23] >= $from and (.time // .ts)[0:23] <= $to)' "$PRIVATE/a-entry.jsonl" > "$EVID/a-entry.jsonl"
  check "P4 zone A's entry served one report in that time, 200" jq -se 'length == 1 and .[0].status == 200' "$EVID/a-entry.jsonl"
  local refused; refused=$(jq -r '.run.startedAt' "$EVID/run-revoked.json")
  jq -c --arg from "$refused" 'select(.ts >= $from and .decision? != null)' "$PRIVATE/a-channel.jsonl" "$PRIVATE/b-channel.jsonl" > "$EVID/channels-of-refused.jsonl"
  [ -n "$refused" ] && [ ! -s "$EVID/channels-of-refused.jsonl" ] && ! grep -qF "$again-read-report" "$EVID/peer-reports.jsonl" \
    && pass "P5 the refused run sent no report from zone B and opened no channel" || fail "P5 the refused run: $(head -c 300 "$EVID/channels-of-refused.jsonl")"
}
