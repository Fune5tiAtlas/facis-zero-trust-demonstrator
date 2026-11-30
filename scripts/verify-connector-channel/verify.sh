#!/usr/bin/env bash
# The Connector's zone gateway inside the attested channel (ZT-26, ZT-28, ZT-18; docs/architecture.md,
# "Through the attested channel"): checks the composition A -> B on two zones set up by kind.sh beside
# this file (README.md). Installs nothing; the probe pods and the one probe lane it creates are removed
# on exit.
#
#   request-through-channel  a zone A caller's request through ztd-connector-gateway (channel mode), the
#                            attested egress, the channel, zone B's attested ingress and ztd-edge (behind
#                            the channel) is answered by the Participant
#   records-per-hop          that request left the zone gateway's record (with `peer`, the entry's server
#                            name, and the local attested egress as upstream), one channel at both attested
#                            gateways (same binding, mutual attestation, TLS 1.3), the allow list's allowed
#                            decision for the listed peer, and the entry's record
#   allow-list-refuses       through ztd-unlisted-gateway, whose client certificate the trust list does not
#                            name, the entry answers 403 CHAN-ZONE-UNKNOWN, with the denied decision
#   entry-not-reachable      ztd-edge has no address outside the cluster, and a workload of its own
#                            namespace other than the attested ingress, given a lane to it, is refused
#   no-lane-out              no policy of the zone gateways names an address, and a pod with the zone
#                            gateway's account and labels does not reach zone B's attested ingress
#   channel-recovers         with the attested egress pod replaced (its channels cut), the next request is
#                            answered, without a caller error
#
# Environment: ZONE_A_KUBECONFIG, ZONE_B_KUBECONFIG, ZTD_EVIDENCE_DIR (the run directory, outside the
# repository), PEER_ADDRESS and PEER_PORT (zone B's attested ingress as zone A reaches it), SERVER_NAME (the
# entry's name), LISTED and UNLISTED (the two zone gateways' certificate identities), IMAGES (recorded).
# Exit status: the number of failed checks; 125 refused.
# Each check passes the status of the condition just before it (SC2319).
# shellcheck disable=SC2319
set -uo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root" || exit 125
# shellcheck source=scripts/tools/pins.env disable=SC1091
. scripts/tools/pins.env
for v in ZONE_A_KUBECONFIG ZONE_B_KUBECONFIG ZTD_EVIDENCE_DIR PEER_ADDRESS PEER_PORT SERVER_NAME LISTED UNLISTED; do
  [ -n "${!v:-}" ] || { echo "verify.sh: $v is required" >&2; exit 125; }
done
EVID=$(cd "$ZTD_EVIDENCE_DIR" && pwd) || exit 125
case $EVID/ in "$root"/*) echo "verify.sh: the run directory is inside the repository" >&2; exit 125;; esac
for tool in kubectl jq; do command -v "$tool" >/dev/null || { echo "verify.sh: $tool is required" >&2; exit 125; }; done

a() { kubectl --kubeconfig "$ZONE_A_KUBECONFIG" "$@"; }
b() { kubectl --kubeconfig "$ZONE_B_KUBECONFIG" "$@"; }
started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
failures=0
: >"$EVID/verdict.txt"
check() { # STATUS NAME DETAIL
  if [ "$1" -eq 0 ]; then echo "PASS  $2" | tee -a "$EVID/verdict.txt"
  else echo "FAIL  $2: $3" | tee -a "$EVID/verdict.txt"; failures=$((failures + 1)); fi
}
# shellcheck disable=SC2317,SC2329 # invoked by the EXIT trap
cleanup() {
  a -n ztd-data delete pod ztd-impostor --ignore-not-found --wait=false >/dev/null 2>&1
  b -n ztd-m3-b delete pod ztd-probe --ignore-not-found --wait=false >/dev/null 2>&1
  b -n ztd-m3-b delete networkpolicy ztd-probe-to-entry --ignore-not-found >/dev/null 2>&1
}
trap cleanup EXIT

# Records, one JSON object per line, since a time: the zone gateways' and the entry's access records,
# the attested gateways' decisions, the allow list's decisions.
envoy_records() { a -n ztd-data logs "deploy/$1" -c envoy --since-time="$2" 2>/dev/null | grep '^{' || true; }
entry_records() { b -n ztd-m3-b logs deploy/ztd-edge -c envoy --since-time="$1" 2>/dev/null | grep '^{' || true; }
allow_events() { b -n ztd-m3-b logs deploy/ztd-edge -c admit-peers --since-time="$1" 2>/dev/null | grep '^{' || true; }
attested() { # ZONE NAMESPACE ROLE SINCE
  "$1" -n "$2" logs -l "app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=$3" -c atls-gateway \
    --since-time="$4" --tail=-1 2>/dev/null | grep '^{' || true
}
now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
# call GATEWAY PATH: an HTTP request of zone A's caller through a zone gateway; sets status, reason, body.
call() {
  a -n ztd-data exec deploy/ztd-caller -c caller -- curl -s -m 60 -i "http://$1:8080$2" 2>/dev/null | tr -d '\r' >"$EVID/answer" || true
  status=$(sed -n '1s/^HTTP[^ ]* \([0-9]*\).*/\1/p' "$EVID/answer")
  reason=$(sed -n 's/^x-facis-reason-code: //Ip' "$EVID/answer" | head -1)
  body=$(sed '1,/^$/d' "$EVID/answer" | head -c 300)
  echo "$1 $2: ${status:-000} ${reason:+$reason }$body" >>"$EVID/calls.txt"
}
nonce() { head -c 6 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
# settle CMD...: the last line CMD prints, waited for up to 30 s (Envoy flushes its access log on an
# interval, 10 s by default, so a record can appear seconds after its answer).
settle() {
  local out="" i
  for i in $(seq 1 15); do
    out=$("$@" | tail -1)
    [ -n "$out" ] && break
    [ "$i" -lt 15 ] && sleep 2
  done
  printf '%s' "$out"
}
# shellcheck disable=SC2329 # invoked through settle
hop_record() { local n=$1; shift; "$@" | jq -c --arg n "$n" 'select((.path // "") | contains($n))'; } # NONCE CMD...

# --- request-through-channel and records-per-hop ---------------------------------------------------------
t1=$(now); sleep 1
n1=$(nonce)
call ztd-connector-gateway "/echo?msg=through-channel-$n1"
[ "$status" = 200 ] && [[ "$body" == *"through-channel-$n1"* ]]
check $? "request-through-channel: zone A's caller -> ztd-connector-gateway -> attested egress -> channel -> attested ingress -> ztd-edge -> Participant, answered 200" \
  "status ${status:-000}, body $body"
sleep 3
gw_rec=$(settle hop_record "$n1" envoy_records ztd-connector-gateway "$t1")
edge_rec=$(settle hop_record "$n1" entry_records "$t1")
left=$(attested a ztd-data egress "$t1" | jq -c 'select(.decision == "established")' | tail -1)
right=$(attested b ztd-m3-b ingress "$t1" | jq -c 'select(.decision == "established")' | tail -1)
allowed=$(allow_events "$t1" | jq -c --arg id "$LISTED" 'select(.payload.state == "allowed" and ((.payload.detail // "") | contains("peer=" + $id)))' | tail -1)
{ echo "$gw_rec"; echo "$left"; echo "$right"; echo "$allowed"; echo "$edge_rec"; } >"$EVID/records-through-channel.jsonl"
[ -n "$gw_rec" ] && jq -e --arg s "$SERVER_NAME" --arg p "$PEER_ADDRESS" \
    '(.status | tostring) == "200" and .peer == $s and .role == "egress:zone-b" and ((.upstream // "") | startswith($p) | not) and ((.upstream // "") | endswith(":8080"))' <<<"$gw_rec" >/dev/null \
  && [ -n "$left" ] && [ -n "$right" ] && [ "$(jq -r .binding <<<"$left")" = "$(jq -r .binding <<<"$right")" ] \
  && [ "$(jq -r .reason <<<"$left")" = mutual_attestation ] && [ "$(jq -r .reason <<<"$right")" = mutual_attestation ] \
  && [ "$(jq -r .tlsVersion <<<"$left")" = 772 ] && [ "$(jq -r .tlsVersion <<<"$right")" = 772 ] \
  && [ -n "$allowed" ] && [ -n "$edge_rec" ] && jq -e '(.status | tostring) == "200" and .role == "ingress"' <<<"$edge_rec" >/dev/null
check $? "records-per-hop: the zone gateway's record (peer $SERVER_NAME, upstream the local attested egress), one channel at both attested gateways (same binding, mutual attestation, TLS 1.3), the allow list's allowed decision for $LISTED, the entry's record" \
  "gateway $gw_rec | egress $left | ingress $right | allow list $allowed | entry $edge_rec"

# --- allow-list-refuses ------------------------------------------------------------------------------------
t2=$(now); sleep 1
n2=$(nonce)
call ztd-unlisted-gateway "/echo?msg=unlisted-$n2"
sleep 3
denied=$(allow_events "$t2" | jq -c --arg id "$UNLISTED" 'select(.payload.state == "denied" and .payload.reason_code == "CHAN-ZONE-UNKNOWN" and ((.payload.detail // "") | contains("peer=" + $id)))' | tail -1)
edge_rec=$(settle hop_record "$n2" entry_records "$t2")
{ echo "$denied"; echo "$edge_rec"; } >"$EVID/records-allow-list.jsonl"
[ "$status" = 403 ] && [ "$reason" = CHAN-ZONE-UNKNOWN ] && [[ "$body" != *"unlisted-$n2"* ]] && [ -n "$denied" ] \
  && jq -e '(.status | tostring) == "403"' <<<"$edge_rec" >/dev/null 2>&1
check $? "allow-list-refuses: through the channel, a counter-connector the trust list does not name ($UNLISTED) is refused 403 CHAN-ZONE-UNKNOWN, as without the channel" \
  "status ${status:-000}, reason ${reason:-none}, decision ${denied:-none}"

# --- entry-not-reachable -----------------------------------------------------------------------------------
svc=$(b -n ztd-m3-b get service ztd-edge -o json 2>/dev/null)
exposed=$(b -n ztd-m3-b get services -o json | jq -r '.items[] | select(.spec.type == "LoadBalancer" or .spec.type == "NodePort") | .metadata.name' | sort | paste -sd' ' -)
# A workload of the entry's namespace, meshed, with its own lane to the entry: refused by the entry.
b -n ztd-m3-b apply -f - >/dev/null <<'EOF'
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: ztd-probe-to-entry}
spec:
  podSelector: {matchLabels: {app.kubernetes.io/name: ztd-probe}}
  policyTypes: [Egress]
  egress: [{to: [{podSelector: {matchLabels: {app.kubernetes.io/name: ztd-edge}}}], ports: [{protocol: TCP, port: 8443}]}]
EOF
probe_out=$(b -n ztd-m3-b run ztd-probe --rm -i --restart=Never --quiet --pod-running-timeout=3m --image "$CURL_IMAGE" \
  --labels app.kubernetes.io/name=ztd-probe,spiffe.io/spire-managed-identity=true \
  --annotations sidecar.istio.io/nativeSidecar=true \
  -- curl -sk -m 20 -o /dev/null -w 'status=%{http_code}' https://ztd-edge:8443/ 2>&1 || true)
echo "probe in ztd-m3-b -> ztd-edge:8443: $probe_out" >>"$EVID/calls.txt"
jq -e '.spec.type == "ClusterIP" and ([.spec.ports[] | select(.nodePort)] | length == 0) and ((.spec.externalIPs // []) | length == 0)' <<<"$svc" >/dev/null \
  && [ "$exposed" = ztd-atls-gateway-ingress ] && [[ "$probe_out" == *"status=000"* ]]
check $? "entry-not-reachable: ztd-edge is ClusterIP only, the namespace's one exposed Service is the attested ingress, and another workload of ztd-m3-b given a lane to it gets no answer" \
  "service $(jq -c '{type: .spec.type, ports: .spec.ports}' <<<"$svc"), exposed '$exposed', probe $probe_out"

# --- no-lane-out ---------------------------------------------------------------------------------------------
policies=$(a -n ztd-data get networkpolicy,ciliumnetworkpolicy -o json | jq -c '[.items[]
  | select(.metadata.name | startswith("ztd-connector-gateway") or startswith("ztd-unlisted-gateway"))]')
addressed=$(jq -r '[.[] | select(tostring | test("toCIDR|ipBlock|fromCIDR|toEntities|toFQDNs")) | .metadata.name] | join(" ")' <<<"$policies")
by_account=$(a -n ztd-data get ciliumnetworkpolicy -o json | jq -r '[.items[]
  | select(.spec.endpointSelector.matchLabels["io.cilium.k8s.policy.serviceaccount"] // "" | test("^ztd-(connector|unlisted)-gateway$")) | .metadata.name] | join(" ")')
before=$(attested b ztd-m3-b ingress "$started" | jq -c 'select(.decision == "refused")' | wc -l | tr -d ' ')
impostor_out=$(a -n ztd-data run ztd-impostor --rm -i --restart=Never --quiet --pod-running-timeout=3m --image "$CURL_IMAGE" \
  --labels app.kubernetes.io/name=ztd-connector-gateway,spiffe.io/spire-managed-identity=true \
  --annotations sidecar.istio.io/nativeSidecar=true \
  --overrides '{"spec":{"serviceAccountName":"ztd-connector-gateway"}}' \
  -- curl -sk -m 20 -o /dev/null -w 'status=%{http_code}' "https://$PEER_ADDRESS:$PEER_PORT/" 2>&1 || true)
sleep 3
after=$(attested b ztd-m3-b ingress "$started" | jq -c 'select(.decision == "refused")' | wc -l | tr -d ' ')
echo "impostor with the zone gateway's account -> zone B's attested ingress: ${impostor_out//$PEER_ADDRESS/<peer>}" >>"$EVID/calls.txt"
[ "$(jq length <<<"$policies")" -ge 4 ] && [ -z "$addressed" ] && [ -z "$by_account" ] \
  && [[ "$impostor_out" == *"status=000"* ]] && [ "$after" = "$before" ]
check $? "no-lane-out: no policy of the zone gateways names an address or selects their accounts out of the cluster, and a pod with the zone gateway's account and labels does not reach zone B's attested ingress" \
  "policies $(jq -r '[.[].metadata.name] | join(" ")' <<<"$policies"), addressed '$addressed', by account '$by_account', impostor $impostor_out, ingress refusals $before -> $after"

# --- channel-recovers ---------------------------------------------------------------------------------------
old=$(a -n ztd-data get pods -l app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=egress -o jsonpath='{.items[*].metadata.name}')
a -n ztd-data delete pod -l app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=egress --wait=true >/dev/null 2>&1
a -n ztd-data rollout status deploy/ztd-atls-gateway-egress --timeout=240s >/dev/null 2>&1
t3=$(now)
for _ in $(seq 1 60); do
  attested a ztd-data egress "$t3" | jq -e 'select(.decision == "started")' >/dev/null 2>&1 && break
  a -n ztd-data logs -l app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=egress -c atls-gateway --tail=-1 2>/dev/null \
    | jq -e 'select(.decision == "started")' >/dev/null 2>&1 && break
  sleep 2
done
new=$(a -n ztd-data get pods -l app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=egress -o jsonpath='{.items[*].metadata.name}')
n3=$(nonce)
call ztd-connector-gateway "/echo?msg=after-cut-$n3"
[ "$status" = 200 ] && [[ "$body" == *"after-cut-$n3"* ]] && [ -n "$new" ] && [ "$new" != "$old" ]
check $? "channel-recovers: with the attested egress pod replaced (its channels cut), the next request is answered 200 without a caller error" \
  "pods '$old' -> '$new', status ${status:-000}, body $body"

# --- records -------------------------------------------------------------------------------------------------
for gw in ztd-connector-gateway ztd-unlisted-gateway; do envoy_records "$gw" "$started" >"$EVID/records-$gw.jsonl"; done
entry_records "$started" >"$EVID/records-ztd-edge.jsonl"
allow_events "$started" >"$EVID/decisions-allow-list.jsonl"
attested a ztd-data egress "$started" >"$EVID/decisions-a-egress.jsonl"
attested b ztd-m3-b ingress "$started" >"$EVID/decisions-b-ingress.jsonl"
rm -f "$EVID/answer"
jq -n --arg started "$started" --arg ended "$(now)" --arg commit "$(git rev-parse HEAD)" \
  --argjson dirty "$([ -z "$(git status --porcelain)" ] && echo false || echo true)" \
  --arg k8s "$(a version -o json 2>/dev/null | jq -r .serverVersion.gitVersion)" --arg kind_node "$KIND_NODE_IMAGE" \
  --arg envoy "$ENVOY_IMAGE" --arg images "${IMAGES:-}" --argjson failures "$failures" \
  '{proof: "verify-connector-channel", started: $started, ended: $ended, commit: $commit, dirty: $dirty, kubernetes: $k8s,
    kind_node_image: $kind_node, envoy: $envoy, images: $images, failures: $failures}' >"$EVID/environment.json"
if [ "$failures" -eq 0 ]; then echo "verdict: all checks passed" | tee -a "$EVID/verdict.txt"
else echo "verdict: $failures check(s) failed" | tee -a "$EVID/verdict.txt"; fi
exit "$failures"
