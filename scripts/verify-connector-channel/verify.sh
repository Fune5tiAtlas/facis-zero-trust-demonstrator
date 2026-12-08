#!/usr/bin/env bash
# The Connector's zone gateway inside the attested channel (ZT-26, ZT-28, ZT-18; docs/architecture.md,
# "Through the attested channel"): checks one direction of the composition on two zones set up by kind.sh
# beside this file (README.md). Installs nothing; the probe pods and the probe lanes it creates are
# removed on exit.
#
#   scripts/verify-connector-channel/verify.sh [--direction a-b|b-a]     (default a-b)
#
# a-b: the caller ztd-caller in zone A's ztd-data, the entry ztd-edge in zone B's ztd-m3-b. b-a: the caller
# ztd-backend in zone B's ztd-m3-b, the entry ztd-edge in zone A's ztd-data. Both entries run the TRAIN allow
# list, reading it from the stand-in of TRAIN's public entry (zone B's by selector, zone A's by one address).
#
#   request-through-channel  a caller's request through ztd-connector-gateway (channel mode), the attested
#                            egress, the channel, the peer zone's attested ingress and ztd-edge (behind
#                            the channel) is answered by the Participant
#   records-per-hop          that request left the zone gateway's record (with `peer`, the entry's server
#                            name, and the local attested egress as upstream), one channel at both attested
#                            gateways (same binding, mutual attestation, TLS 1.3), the allow list's allowed
#                            decision for the listed peer, and the entry's record (upstream the
#                            Participant's Service)
#   host-rewritten           the Participant's sidecar received the request with Host rewritten to the
#                            upstream Service name, from the entry's identity
#   allow-list-refuses       through ztd-unlisted-gateway, whose client certificate the trust list does not
#                            name, the entry answers 403 CHAN-ZONE-UNKNOWN, with the denied decision
#   public-entry-read-only   the stand-in of TRAIN's public entry, by its name on zone B's node, answers GET of
#                            the VC, the list and the DID document, and 404 to a write (POST, PUT, DELETE) and
#                            to the TSPA's API paths
#   entry-not-reachable      ztd-edge has no address outside the cluster, and a meshed workload of its own
#                            namespace other than the attested ingress, given a lane to it (both ends) and
#                            the listed gateway's client certificate (which the entry accepts through the
#                            channel), gets no answer and leaves no record at the entry: the mesh refuses it
#   no-lane-out              no policy of the zone gateways names an address, and a pod with the zone
#                            gateway's account and labels does not reach the peer zone's attested ingress
#   channel-recovers         with the attested egress pod replaced (its channels cut), the next request is
#                            answered, without a caller error, over a new channel (a binding other than the
#                            first, recorded at both attested gateways)
# b-a only, after the set-up of B -> A on the zones A -> B had run on:
#   other-role-unchanged     zone A's attested egress pods and zone B's attested ingress pods are the ones of
#                            the baseline kind.sh took before it added B -> A (same UIDs, same generation),
#                            and the A -> B channels open at the baseline still carry A -> B (no new channel)
#   ingress-no-lane-out      a meshed pod with the shared account atls-gateway and zone B's attested ingress
#                            role's labels does not reach zone A's attested ingress; with the egress role's
#                            labels, the control, it does
#   direct-caller-refused    zone B's caller ztd-backend calling the attested egress directly gets no answer
#                            and leaves no record at zone A's entry: with its own lanes the network refuses it
#                            (a pod with the zone gateway's account and ztd-backend's labels is refused too);
#                            with a lane to the egress at both ends the egress's mesh rule does (that pod is
#                            then answered 200 and recorded)
#   role-isolation           both roles' pods of both zones run under the shared account atls-gateway; beside
#                            zone B's entry (default deny), a meshed pod with that account and the egress
#                            role's labels is dropped by the network (no answer, no record), and with the
#                            ingress role's labels it is answered; zone A's entry, which the plane's
#                            allow-intra-plane opens, is recorded as the limit, not counted
#   a-b-again                after B -> A, a request A -> B is still answered through the channel
#   other-role-unchanged-detects  last: the comparison of other-role-unchanged reports the A -> B connections
#                            dropped (zone A's zone gateway pod replaced) and zone B's attested ingress pod replaced
#
# The records written to the run directory name cluster addresses by their Service (<ztd-atls-gateway-egress>,
# <ztd-participant>) or as <cluster-address>, and the peer's address as <peer>.
#
# Environment: ZONE_A_KUBECONFIG, ZONE_B_KUBECONFIG, ZTD_EVIDENCE_DIR (the run directory of this direction,
# outside the repository), PEER_ADDRESS and PEER_PORT (the peer zone's attested ingress as the caller zone
# reaches it), SERVER_NAME (the entry's name), IMAGES (recorded); a-b: LISTED and UNLISTED (the two zone
# gateways' certificate identities, of the caller zone's two zone gateways); PUBLIC_ENTRY (https://<name>:<port>
# of the public entry's stand-in), PUBLIC_ADDRESS (zone B's node, where the name leads from outside zone B),
# PUBLIC_CA (its certificate's CA) and FRAMEWORK; b-a: BASELINE (the baseline file kind.sh wrote before
# adding B -> A).
# Exit status: the number of failed checks; 125 refused.
# Each check passes the status of the condition just before it (SC2319).
# shellcheck disable=SC2319
set -uo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root" || exit 125
# shellcheck source=scripts/tools/pins.env disable=SC1091
. scripts/tools/pins.env
direction=a-b
while [ $# -gt 0 ]; do
  case $1 in
    --direction) direction=${2:-}; shift 2 || { echo "verify.sh: --direction needs a-b or b-a" >&2; exit 125; } ;;
    --direction=*) direction=${1#*=}; shift ;;
    *) echo "usage: $0 [--direction a-b|b-a]" >&2; exit 125 ;;
  esac
done
# cz cns: the caller's zone and namespace; ez ens: the entry's; peer: the egress route's peer name.
case $direction in
  a-b) cz=a cns=ztd-data ez=b ens=ztd-m3-b peer=zone-b caller=ztd-caller gateways=(ztd-connector-gateway ztd-unlisted-gateway)
       required=(LISTED UNLISTED) ;;
  b-a) cz=b cns=ztd-m3-b ez=a ens=ztd-data peer=zone-a caller=ztd-backend gateways=(ztd-connector-gateway ztd-unlisted-gateway)
       required=(LISTED UNLISTED BASELINE) ;;
  *) echo "verify.sh: --direction must be a-b or b-a, not '$direction'" >&2; exit 125 ;;
esac
CZ=${cz^^} EZ=${ez^^}
for v in ZONE_A_KUBECONFIG ZONE_B_KUBECONFIG ZTD_EVIDENCE_DIR PEER_ADDRESS PEER_PORT SERVER_NAME PUBLIC_ENTRY PUBLIC_ADDRESS PUBLIC_CA FRAMEWORK \
  "${required[@]}"; do
  [ -n "${!v:-}" ] || { echo "verify.sh: $v is required" >&2; exit 125; }
done
EVID=$(cd "$ZTD_EVIDENCE_DIR" && pwd) || exit 125
case $EVID/ in "$root"/*) echo "verify.sh: the run directory is inside the repository" >&2; exit 125;; esac
for tool in kubectl jq curl; do command -v "$tool" >/dev/null || { echo "verify.sh: $tool is required" >&2; exit 125; }; done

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
  "$cz" -n "$cns" delete pod ztd-impostor --ignore-not-found --wait=false >/dev/null 2>&1
  "$ez" -n "$ens" delete pod ztd-probe ztd-egress-role-probe ztd-ingress-role-probe --ignore-not-found --wait=false >/dev/null 2>&1
  "$cz" -n "$cns" delete pod ztd-egress-role-probe ztd-ingress-role-probe --ignore-not-found --wait=false >/dev/null 2>&1
  "$ez" -n "$ens" delete telemetry ztd-participant-host-probe --ignore-not-found >/dev/null 2>&1
  "$cz" -n "$cns" delete pod ztd-ingress-leave-probe ztd-egress-leave-probe ztd-direct-probe --ignore-not-found --wait=false >/dev/null 2>&1
  "$ez" -n "$ens" delete secret ztd-probe-client-tls --ignore-not-found >/dev/null 2>&1
  "$ez" -n "$ens" delete networkpolicy ztd-probe-to-entry ztd-probe-into-entry --ignore-not-found >/dev/null 2>&1
  "$cz" -n "$cns" delete networkpolicy ztd-probe-backend-to-egress ztd-probe-backend-into-egress --ignore-not-found >/dev/null 2>&1
}
trap cleanup EXIT

# Records, one JSON object per line, since a time: the zone gateways' and the entry's access records,
# the attested gateways' decisions, the allow list's decisions.
# The attested roles are read by label without the probe pods of role-isolation (ztd.facis.io/probe), which
# carry a role's labels but no gateway container.
envoy_records() { "$cz" -n "$cns" logs "deploy/$1" -c envoy --since-time="$2" 2>/dev/null | grep '^{' || true; }
entry_records() { "$ez" -n "$ens" logs deploy/ztd-edge -c envoy --since-time="$1" 2>/dev/null | grep '^{' || true; }
# shellcheck disable=SC2317,SC2329 # called through hop_record
zone_entry_records() { "$1" -n "$2" logs deploy/ztd-edge -c envoy --since-time="$3" 2>/dev/null | grep '^{' || true; } # ZONE NAMESPACE SINCE
allow_events() { "$ez" -n "$ens" logs deploy/ztd-edge -c admit-peers --since-time="$1" 2>/dev/null | grep '^{' || true; }
attested() { # ZONE NAMESPACE ROLE SINCE
  "$1" -n "$2" logs -l "app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=$3,!ztd.facis.io/probe" -c atls-gateway \
    --since-time="$4" --tail=-1 2>/dev/null | grep '^{' || true
}
now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
# call GATEWAY PATH: an HTTP request of the caller zone's caller through a zone gateway; sets status, reason, body.
call() {
  "$cz" -n "$cns" exec "deploy/$caller" -c caller -- curl -s -m 60 -i "http://$1:8080$2" 2>/dev/null | tr -d '\r' >"$EVID/answer" || true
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
# shellcheck disable=SC2317,SC2329 # invoked through settle
hop_record() { local n=$1; shift; "$@" | jq -c --arg n "$n" 'select((.path // "") | contains($n))'; } # NONCE CMD...
# shellcheck disable=SC2317,SC2329 # invoked through settle
allowed_event() { allow_events "$1" | jq -c --arg id "$LISTED" 'select(.payload.state == "allowed" and ((.payload.detail // "") | contains("peer=" + $id)))'; } # SINCE

egress_ip=$("$cz" -n "$cns" get service ztd-atls-gateway-egress -o jsonpath='{.spec.clusterIP}' 2>/dev/null)
participant_ip=$("$ez" -n "$ens" get service ztd-participant -o jsonpath='{.spec.clusterIP}' 2>/dev/null)
participant_port=$("$ez" -n "$ens" get service ztd-participant -o jsonpath='{.spec.ports[0].port}' 2>/dev/null)
# redact FILE...: the cluster's addresses replaced by the Service they belong to, the peer's by <peer>.
redact() {
  local args=() f
  [ -n "$egress_ip" ] && args+=(-e "s/${egress_ip//./[.]}:/<ztd-atls-gateway-egress>:/g")
  [ -n "$participant_ip" ] && args+=(-e "s/${participant_ip//./[.]}:/<ztd-participant>:/g")
  args+=(-e "s/${PEER_ADDRESS//./[.]}/<peer>/g" -e 's/"upstream":"[0-9]+([.][0-9]+){3}:/"upstream":"<cluster-address>:/g')
  for f in "$@"; do [ -f "$f" ] && sed -E -i "${args[@]}" "$f"; done
  return 0
}

# --- other-role-unchanged (b-a, first: nothing of this run touches A -> B before it) -----------------------
if [ "$direction" = b-a ]; then
  uids() { "$1" -n "$2" get pods -l "app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=$3,!ztd.facis.io/probe" \
    -o jsonpath='{range .items[*]}{.metadata.uid}{"\n"}{end}' 2>/dev/null | sort | paste -sd' ' -; }
  generation() { "$1" -n "$2" get "$3" -o jsonpath='{.metadata.generation}' 2>/dev/null; }
  base_a=$(jq -r '.zoneAEgress.uids' "$BASELINE" 2>/dev/null) base_b=$(jq -r '.zoneBIngress.uids' "$BASELINE" 2>/dev/null)
  base_ga=$(jq -r '.zoneAEgress.generation' "$BASELINE" 2>/dev/null) base_gb=$(jq -r '.zoneBIngress.generation' "$BASELINE" 2>/dev/null)
  base_t=$(jq -r '.at' "$BASELINE" 2>/dev/null)
  # other_role_state: compares the A -> B roles with the baseline; sets orc_detail, returns 0 when unchanged.
  # The A -> B calls of zone A's caller, as many as the baseline's warm-up opened channels for: each is
  # carried by a channel Envoy holds in its pool since the baseline, so zone A's egress records no new one.
  other_role_state() {
    local now_a now_b now_ga now_gb ab_ok=0 new_channels ingress_refused n
    now_a=$(uids a ztd-data egress) now_b=$(uids b ztd-m3-b ingress)
    now_ga=$(generation a ztd-data deploy/ztd-atls-gateway-egress) now_gb=$(generation b ztd-m3-b deploy/ztd-atls-gateway-ingress)
    for _ in 1 2 3 4; do
      n=$(nonce)
      a -n ztd-data exec deploy/ztd-caller -c caller -- curl -s -m 60 -o /dev/null -w '%{http_code}' \
        "http://ztd-connector-gateway:8080/echo?msg=open-$n" 2>/dev/null | grep -qx 200 && ab_ok=$((ab_ok + 1))
    done
    sleep 2
    new_channels=$(attested a ztd-data egress "$base_t" | jq -c 'select(.decision == "established" or .decision == "refused" or .decision == "started")' | wc -l | tr -d ' ')
    ingress_refused=$(attested b ztd-m3-b ingress "$base_t" | jq -c 'select(.decision == "refused" or .decision == "started")' | wc -l | tr -d ' ')
    orc_detail="zone A egress pods '$base_a' -> '$now_a' (generation $base_ga -> $now_ga), zone B ingress pods '$base_b' -> '$now_b' (generation $base_gb -> $now_gb), A -> B answered $ab_ok of 4, new decisions at zone A's egress $new_channels, at zone B's ingress $ingress_refused"
    [ -n "$base_a" ] && [ -n "$base_b" ] && [ "$now_a" = "$base_a" ] && [ "$now_b" = "$base_b" ] \
      && [ -n "$base_ga" ] && [ "$now_ga" = "$base_ga" ] && [ -n "$base_gb" ] && [ "$now_gb" = "$base_gb" ] \
      && [ "$ab_ok" = 4 ] && [ "$new_channels" = 0 ] && [ "$ingress_refused" = 0 ]
  }
  other_role_state
  rc=$?
  echo "other-role-unchanged: $orc_detail" >>"$EVID/calls.txt"
  check $rc "other-role-unchanged: adding B -> A left zone A's attested egress pods and zone B's attested ingress pods as they were (same pods, same generation), and the A -> B channels open before it still carry A -> B (no new channel, no refusal)" \
    "$orc_detail"
fi

# --- request-through-channel and records-per-hop ---------------------------------------------------------
t1=$(now); sleep 1
n1=$(nonce)
call ztd-connector-gateway "/echo?msg=through-channel-$n1"
[ "$status" = 200 ] && [[ "$body" == *"through-channel-$n1"* ]]
check $? "request-through-channel: zone $CZ's caller -> ztd-connector-gateway -> attested egress -> channel -> attested ingress -> ztd-edge -> Participant, answered 200" \
  "status ${status:-000}, body $body"
sleep 3
gw_rec=$(settle hop_record "$n1" envoy_records ztd-connector-gateway "$t1")
edge_rec=$(settle hop_record "$n1" entry_records "$t1")
left=$(attested "$cz" "$cns" egress "$t1" | jq -c 'select(.decision == "established")' | tail -1)
right=$(attested "$ez" "$ens" ingress "$t1" | jq -c 'select(.decision == "established")' | tail -1)
allowed=$(settle allowed_event "$t1")
{ echo "$gw_rec"; echo "$left"; echo "$right"; echo "$allowed"; echo "$edge_rec"; } >"$EVID/records-through-channel.jsonl"
[ -n "$gw_rec" ] && [ -n "$egress_ip" ] && jq -e --arg s "$SERVER_NAME" --arg u "$egress_ip:8080" --arg r "egress:$peer" \
    '(.status | tostring) == "200" and .peer == $s and .role == $r and .upstream == $u' <<<"$gw_rec" >/dev/null \
  && [ -n "$left" ] && [ -n "$right" ] && [ "$(jq -r .binding <<<"$left")" = "$(jq -r .binding <<<"$right")" ] \
  && [ "$(jq -r .reason <<<"$left")" = mutual_attestation ] && [ "$(jq -r .reason <<<"$right")" = mutual_attestation ] \
  && [ "$(jq -r .tlsVersion <<<"$left")" = 772 ] && [ "$(jq -r .tlsVersion <<<"$right")" = 772 ] \
  && [ -n "$allowed" ] && [ -n "$edge_rec" ] && [ -n "$participant_ip" ] \
  && jq -e --arg p "$participant_ip:$participant_port" '(.status | tostring) == "200" and .role == "ingress" and .upstream == $p' <<<"$edge_rec" >/dev/null
check $? "records-per-hop: the zone gateway's record (peer $SERVER_NAME, upstream the local attested egress Service), one channel at both attested gateways (same binding, mutual attestation, TLS 1.3), the allow list's allowed decision for $LISTED, the entry's record (upstream the Participant's Service)" \
  "gateway $gw_rec | egress $left | ingress $right | allow list $allowed | entry $edge_rec"

# --- host-rewritten ------------------------------------------------------------------------------------------
# The Host the Participant receives, read from its sidecar: for this check only, a Telemetry of the entry's
# namespace that selects the Participant logs every request it serves through the mesh's denial-log
# provider (its record carries the authority), removed after the request.
want_host="ztd-participant.$ens.svc.cluster.local"
"$ez" -n "$ens" apply -f - >/dev/null <<'EOF'
apiVersion: telemetry.istio.io/v1
kind: Telemetry
metadata: {name: ztd-participant-host-probe}
spec:
  selector: {matchLabels: {app.kubernetes.io/name: ztd-participant}}
  accessLogging: [{providers: [{name: denial-log}]}]
EOF
# The Telemetry reaches the Participant's sidecar within seconds to a minute: a request every 6 s until the
# sidecar records one, at most 15.
th=$(now); sleep 1
hosts=""
for _ in $(seq 1 15); do
  nh=$(nonce)
  call ztd-connector-gateway "/echo?msg=host-$nh"
  sleep 6
  hosts=$("$ez" -n "$ens" logs deploy/ztd-participant -c istio-proxy --since-time="$th" 2>/dev/null | grep '^{' \
    | jq -r 'select((.code | tostring) == "200") | "\(.authority) from \(.source)"' 2>/dev/null | sort -u | paste -sd';' -)
  [ -n "$hosts" ] && break
done
"$ez" -n "$ens" delete telemetry ztd-participant-host-probe --ignore-not-found >/dev/null 2>&1
echo "host-rewritten: /echo?msg=host-$nh: ${status:-000}, Host at the Participant's sidecar: ${hosts:-none}" >>"$EVID/calls.txt"
[ "$status" = 200 ] && [[ "$body" == *"host-$nh"* ]] && [ -n "$hosts" ] && [[ "$hosts" != *";"* ]] && [ "${hosts%% from *}" = "$want_host" ] && [[ "$hosts" == *"/ns/$ens/sa/ztd-edge" ]]
check $? "host-rewritten: the entry forwards the request to the Participant with Host rewritten to the upstream Service name ($want_host)" \
  "status ${status:-000}, Host at the Participant ${hosts:-none}"

# --- allow-list-refuses --------------------------------------------------------------------------------------
t2=$(now); sleep 1
n2=$(nonce)
call ztd-unlisted-gateway "/echo?msg=unlisted-$n2"
sleep 3
denied=$(allow_events "$t2" | jq -c --arg id "$UNLISTED" 'select(.payload.state == "denied" and .payload.reason_code == "CHAN-ZONE-UNKNOWN" and ((.payload.detail // "") | contains("peer=" + $id)))' | tail -1)
edge_rec=$(settle hop_record "$n2" entry_records "$t2")
{ echo "$denied"; echo "$edge_rec"; } >"$EVID/records-allow-list.jsonl"
[ "$status" = 403 ] && [ "$reason" = CHAN-ZONE-UNKNOWN ] && [[ "$body" != *"unlisted-$n2"* ]] && [ -n "$denied" ] \
  && jq -e '(.status | tostring) == "403"' <<<"$edge_rec" >/dev/null 2>&1
check $? "allow-list-refuses: through the channel, a counter-connector the trust list does not name ($UNLISTED) is refused 403 CHAN-ZONE-UNKNOWN by zone $EZ's entry, as without the channel" \
  "status ${status:-000}, reason ${reason:-none}, decision ${denied:-none}"

# --- public-entry-read-only ------------------------------------------------------------------------------------
# The stand-in of TRAIN's public entry, by its name at the address it has from outside zone B (zone B's node),
# under its CA: the reads both entries make answer 200; a write and the TSPA's API paths answer 404.
pub_host=${PUBLIC_ENTRY#https://}; pub_host=${pub_host%%:*}; pub_port=${PUBLIC_ENTRY##*:}
api="$PUBLIC_ENTRY/tspa-service/tspa/v1/$FRAMEWORK"
pub() { # METHOD URL: the status
  curl -s -m 10 -o /dev/null -w '%{http_code}' --cacert "$PUBLIC_CA" --resolve "$pub_host:$pub_port:$PUBLIC_ADDRESS" -X "$1" "$2" 2>/dev/null || true
}
pub_seen=""
for r in "GET $api/vc/trust-list 200" "GET $api/trust-list 200" "GET $PUBLIC_ENTRY/.well-known/did.json 200" \
         "POST $api/vc/trust-list 404" "PUT $api/trust-list 404" "DELETE $api/trust-list 404" \
         "PUT $api/trust-list/tsp 404" "GET $PUBLIC_ENTRY/tspa-service/api/docs 404"; do
  read -r m u want <<<"$r"
  got=$(pub "$m" "$u")
  pub_seen+="$m ${u#"$PUBLIC_ENTRY"} $got; "
  [ "$got" = "$want" ] || pub_seen+="(want $want) "
done
echo "public-entry-read-only: $pub_seen" >>"$EVID/calls.txt"
[[ "$pub_seen" != *want* ]]
check $? "public-entry-read-only: the public entry's stand-in, by its name on zone B's node, answers the reads of the VC, the list and the DID document and 404 to every write and to the TSPA's API" \
  "$pub_seen"

# --- entry-not-reachable -----------------------------------------------------------------------------------
svc=$("$ez" -n "$ens" get service ztd-edge -o json 2>/dev/null)
exposed=$("$ez" -n "$ens" get services -o json | jq -r '.items[] | select(.spec.type == "LoadBalancer" or .spec.type == "NodePort") | .metadata.name' | sort | paste -sd' ' -)
# A meshed workload of the entry's namespace with a lane to the entry (both ends of it: ztd-m3-b denies by
# default; ztd-data admits its own pods, and the lane adds nothing there) and, in a-b, the client
# certificate of the listed zone gateway, which the entry accepts through the channel (request-through-
# channel): only the mesh's rule for the entry, the attested ingress's identity only, refuses it. With that
# rule widened to the namespace the same probe is answered 200.
"$ez" -n "$ens" apply -f - >/dev/null <<'EOF'
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: ztd-probe-to-entry}
spec:
  podSelector: {matchLabels: {app.kubernetes.io/name: ztd-probe}}
  policyTypes: [Egress]
  egress: [{to: [{podSelector: {matchLabels: {app.kubernetes.io/name: ztd-edge}}}], ports: [{protocol: TCP, port: 8443}]}]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: ztd-probe-into-entry}
spec:
  podSelector: {matchLabels: {app.kubernetes.io/name: ztd-edge}}
  policyTypes: [Ingress]
  ingress: [{from: [{podSelector: {matchLabels: {app.kubernetes.io/name: ztd-probe}}}], ports: [{protocol: TCP, port: 8443}]}]
EOF
# The listed gateway's client certificate, copied beside the entry (role-isolation's probes use it too).
"$cz" -n "$cns" get secret ztd-connector-gateway-client-tls -o json \
  | jq --arg ns "$ens" '{apiVersion, kind, type, data, metadata: {name: "ztd-probe-client-tls", namespace: $ns}}' | "$ez" apply -f - >/dev/null 2>&1
probe_tls=(--cert /tls/tls.crt --key /tls/tls.key) probe_with="the listed gateway's client certificate"
probe_volume='volumeMounts: [{name: tls, mountPath: /tls, readOnly: true}]'
probe_volumes='volumes: [{name: tls, secret: {secretName: ztd-probe-client-tls}}]'
"$ez" -n "$ens" apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: ztd-probe
  labels: {app.kubernetes.io/name: ztd-probe, spiffe.io/spire-managed-identity: "true"}
  annotations: {sidecar.istio.io/nativeSidecar: "true"}
spec:
  restartPolicy: Never
  containers:
    - name: probe
      image: $CURL_IMAGE
      command: [sleep, "600"]
      $probe_volume
  $probe_volumes
EOF
tp=$(now); sleep 1
np=$(nonce)
probe_out="not ready"
if "$ez" -n "$ens" wait --for=condition=Ready pod/ztd-probe --timeout=180s >/dev/null 2>&1; then
  meshed=$("$ez" -n "$ens" get pod ztd-probe -o json | jq -r '[(.spec.initContainers // [])[], .spec.containers[] | .name] | join(",")')
  probe_out=$("$ez" -n "$ens" exec ztd-probe -c probe -- curl -sk -m 20 ${probe_tls[@]+"${probe_tls[@]}"} -o /dev/null \
    -w 'status=%{http_code}' "https://ztd-edge:8443/echo?msg=probe-$np" 2>&1 || true)
fi
sleep 12   # the entry's access log is flushed on an interval: a record of the probe would be there by now
probe_rec=$(hop_record "$np" entry_records "$tp" | tail -1)
echo "probe in $ens (containers ${meshed:-none}, $probe_with) -> ztd-edge:8443: $probe_out, entry record: ${probe_rec:-none}" >>"$EVID/calls.txt"
jq -e '.spec.type == "ClusterIP" and ([.spec.ports[] | select(.nodePort)] | length == 0) and ((.spec.externalIPs // []) | length == 0)' <<<"$svc" >/dev/null \
  && [ "$exposed" = ztd-atls-gateway-ingress ] && [[ "${meshed:-}" == *istio-proxy* ]] && [[ "$probe_out" == *"status=000"* ]] && [ -z "$probe_rec" ]
check $? "entry-not-reachable: zone $EZ's ztd-edge is ClusterIP only, the namespace's one exposed Service is the attested ingress, and another meshed workload of $ens given a lane to it and a client certificate the entry accepts gets no answer and leaves no record at the entry" \
  "service $(jq -c '{type: .spec.type, ports: .spec.ports}' <<<"$svc"), exposed '$exposed', probe containers ${meshed:-none}, probe $probe_out, entry record ${probe_rec:-none}"
"$ez" -n "$ens" delete pod ztd-probe --ignore-not-found --wait=false >/dev/null 2>&1
"$ez" -n "$ens" delete networkpolicy ztd-probe-to-entry ztd-probe-into-entry --ignore-not-found >/dev/null 2>&1

# --- no-lane-out ---------------------------------------------------------------------------------------------
policies=$("$cz" -n "$cns" get networkpolicy,ciliumnetworkpolicy -o json | jq -c '[.items[]
  | select(.metadata.name | startswith("ztd-connector-gateway") or startswith("ztd-unlisted-gateway"))]')
addressed=$(jq -r '[.[] | select(tostring | test("toCIDR|ipBlock|fromCIDR|toEntities|toFQDNs")) | .metadata.name] | join(" ")' <<<"$policies")
by_account=$("$cz" -n "$cns" get ciliumnetworkpolicy -o json | jq -r '[.items[]
  | select(.spec.endpointSelector.matchLabels["io.cilium.k8s.policy.serviceaccount"] // "" | test("^ztd-(connector|unlisted)-gateway$")) | .metadata.name] | join(" ")')
before=$(attested "$ez" "$ens" ingress "$started" | jq -c 'select(.decision == "refused")' | wc -l | tr -d ' ')
impostor_out=$("$cz" -n "$cns" run ztd-impostor --rm -i --restart=Never --quiet --pod-running-timeout=3m --image "$CURL_IMAGE" \
  --labels app.kubernetes.io/name=ztd-connector-gateway,spiffe.io/spire-managed-identity=true \
  --annotations sidecar.istio.io/nativeSidecar=true \
  --overrides '{"spec":{"serviceAccountName":"ztd-connector-gateway"}}' \
  -- curl -sk -m 20 -o /dev/null -w 'status=%{http_code}' "https://$PEER_ADDRESS:$PEER_PORT/" 2>&1 || true)
sleep 3
after=$(attested "$ez" "$ens" ingress "$started" | jq -c 'select(.decision == "refused")' | wc -l | tr -d ' ')
echo "impostor with the zone gateway's account -> zone $EZ's attested ingress: ${impostor_out//$PEER_ADDRESS/<peer>}" >>"$EVID/calls.txt"
# Each zone gateway in the channel mode renders three network policies (-callers, -channel, -dns).
[ "$(jq length <<<"$policies")" -ge $((3 * ${#gateways[@]})) ] && [ -z "$addressed" ] && [ -z "$by_account" ] \
  && [[ "$impostor_out" == *"status=000"* ]] && [ "$after" = "$before" ]
check $? "no-lane-out: no policy of the zone gateways names an address or selects their accounts out of the cluster, and a pod with the zone gateway's account and labels does not reach zone $EZ's attested ingress" \
  "policies $(jq -r '[.[].metadata.name] | join(" ")' <<<"$policies"), addressed '$addressed', by account '$by_account', impostor $impostor_out, ingress refusals $before -> $after"

# --- ingress-no-lane-out (b-a) -------------------------------------------------------------------------------
# Beside zone B's attested gateway, a meshed pod with the shared account atls-gateway and the ingress role's
# labels (and a probe label of its own), never Ready, opens a connection to zone A's attested ingress: no
# policy admits it and zone A's ingress records nothing. The control, the same pod with the egress role's
# labels, reaches it over the egress role's lane out (the account and the egress label) and is recorded
# there: the lane out tells the roles apart by the label alone.
if [ "$direction" = b-a ]; then
  # leave_probe ROLE: sets leave_out, leave_meshed, leave_seen (zone A's ingress decisions during the probe).
  leave_probe() {
    local role=$1 t
    b -n ztd-m3-b apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: ztd-$role-leave-probe
  labels: {app.kubernetes.io/name: atls-gateway, app.kubernetes.io/component: $role, app.kubernetes.io/part-of: facis-zero-trust-demonstrator, ztd.facis.io/probe: leave, spiffe.io/spire-managed-identity: "true"}
  annotations: {sidecar.istio.io/nativeSidecar: "true"}
spec:
  restartPolicy: Never
  serviceAccountName: atls-gateway
  readinessGates: [{conditionType: ztd.facis.io/never-an-endpoint}]
  containers:
    - name: probe
      image: $CURL_IMAGE
      command: [sleep, "600"]
EOF
    leave_out="not running" leave_meshed=""
    t=$(now); sleep 1
    if b -n ztd-m3-b wait --for=condition=ContainersReady "pod/ztd-$role-leave-probe" --timeout=180s >/dev/null 2>&1; then
      leave_meshed=$(b -n ztd-m3-b get pod "ztd-$role-leave-probe" -o json | jq -r '[(.spec.initContainers // [])[], .spec.containers[] | .name] | join(",")')
      leave_out=$(b -n ztd-m3-b exec "ztd-$role-leave-probe" -c probe -- curl -sk -m 20 -o /dev/null \
        -w 'status=%{http_code}' "https://$PEER_ADDRESS:$PEER_PORT/" 2>&1 || true)
    fi
    sleep 3
    leave_seen=$(attested a ztd-data ingress "$t" | jq -c 'select(.decision != "started")' | wc -l | tr -d ' ')
    b -n ztd-m3-b delete pod "ztd-$role-leave-probe" --ignore-not-found --wait=true --timeout=120s >/dev/null 2>&1
    echo "ingress-no-lane-out: $role-role pod in ztd-m3-b (containers ${leave_meshed:-none}) -> zone A's attested ingress: ${leave_out//$PEER_ADDRESS/<peer>}, decisions at zone A's ingress: $leave_seen" >>"$EVID/calls.txt"
  }
  leave_probe ingress
  in_out=$leave_out in_meshed=$leave_meshed in_seen=$leave_seen
  leave_probe egress
  [[ "$in_meshed" == *istio-proxy* ]] && [[ "$in_out" == *"status=000"* ]] && [ "$in_seen" = 0 ] \
    && [[ "$leave_meshed" == *istio-proxy* ]] && [ "$leave_seen" -ge 1 ]
  check $? "ingress-no-lane-out: a meshed pod with the shared account atls-gateway and zone B's attested ingress role's labels does not reach zone A's attested ingress (no decision recorded there), and the same pod with the egress role's labels does (recorded)" \
    "ingress-role probe (containers ${in_meshed:-none}) ${in_out//$PEER_ADDRESS/<peer>}, decisions $in_seen; egress-role control (containers ${leave_meshed:-none}) ${leave_out//$PEER_ADDRESS/<peer>}, decisions $leave_seen"
fi

# --- direct-caller-refused (b-a) ------------------------------------------------------------------------------
# Zone B's caller ztd-backend calls the attested egress directly, for zone A's entry (its server name, so that
# zone A's entry records the request when it is carried). Which layer refuses is measured against a probe pod
# that differs from ztd-backend in one thing only, its identity: the zone gateway's account (which the egress's
# mesh rule admits) with ztd-backend's labels (which no lane of the chart selects), never Ready. Both present
# the same listed client certificate (zone A's entry asks for one), from ztd-backend's secret
# ztd-backend-client-tls; every call records whether the caller held it, and each must have.
#   1. ztd-backend, its own lanes (to the zone gateway alone): no answer;
#   2. the probe, the same lanes: no answer: the network refuses ztd-backend's labels, whatever the identity;
#   3. with a lane for ztd-backend's labels to the egress added at both ends, the probe: answered 200 and
#      recorded at zone A's entry: the lane is open and the call's shape carries a request the rule admits;
#   4. ztd-backend, the same lane: no answer: only the identity differs from 3, so the egress's mesh rule
#      refuses it.
# Zone A's entry records none of 1, 2 and 4. A refused call counts only as a refused connection (curl's exit
# 7 not connected, 28 timed out, 35 TLS failed, 52 empty reply, 56 reset): a call that never left the pod (a
# bad URL, an unknown name) fails. The caller's own sidecar ends curl's connection, so curl reads the same
# refusal (exit 35) whichever layer refused: the layer is told by the probe, not by the exit code.
# The probe lanes and the probe pod are removed before the section (a run killed before its cleanup leaves
# them; what was found is recorded) and after it; the check fails when either removal leaves one or the
# listing that tells fails. ztd-backend is called by its pod's name (a Ready pod not terminating), since the
# probe carries its labels.
if [ "$direction" = b-a ]; then
  # direct_call TARGET TAG: from TARGET (ztd-backend's pod -c caller, or the probe pod), sets direct_out
  # (status and curl's exit), direct_refused and direct_rec (zone A's entry record of the call, empty when
  # none). TAG goes into the URL: no space.
  direct_call() {
    local n t rc target=$1
    n=$(nonce) t=$(now); sleep 1
    # shellcheck disable=SC2016,SC2086 # expanded by the pod's shell, from its arguments; TARGET is words
    direct_out=$(b -n ztd-m3-b exec $target -- sh -c 'c="" h=no; [ -r /tls/tls.crt ] && c="--cert /tls/tls.crt --key /tls/tls.key" h=yes
      curl -sk -m 20 $c -o /dev/null -w "status=%{http_code}" \
      --connect-to "$1:8080:ztd-atls-gateway-egress:8080" "https://$1:8080/echo?msg=$2"; r=$?; echo " cert=$h curl=$r"' sh \
      "$SERVER_NAME" "direct-$2-$n" 2>/dev/null)
    rc=$(sed -n 's/.* curl=\([0-9]*\)$/\1/p' <<<"$direct_out")
    case $rc in 7|28|35|52|56) direct_refused=1 ;; *) direct_refused=0 ;; esac
    sleep 12   # the entry's access log is flushed on an interval: a record of the call would be there by now
    direct_rec=$(hop_record "$n" entry_records "$t" | tail -1)
    echo "direct-caller-refused: ${target%% *} -> ztd-atls-gateway-egress:8080 ($2): ${direct_out:-no output}, zone A's entry record ${direct_rec:-none}" >>"$EVID/calls.txt"
  }
  # refused OUT REFUSED REC: the caller held the certificate, and the call got no answer, as a refused
  # connection, and left no record.
  refused() { [[ "$1" == *"cert=yes"* ]] && [[ "$1" == *"status=000"* ]] && [ "$2" = 1 ] && [ -z "$3" ]; }
  # temporary_objects: sets direct_left to the probe lanes and probe pod present, "" when none; returns 1 and
  # sets direct_left to "unknown" when the listing itself fails (an API error is never read as none left).
  temporary_objects() {
    local objects
    if ! objects=$(b -n ztd-m3-b get networkpolicy,pod -o name 2>&1); then
      direct_left="unknown (the listing failed: ${objects//$'\n'/ })"
      return 1
    fi
    direct_left=$(grep -E '/(ztd-probe-backend-to-egress|ztd-probe-backend-into-egress|ztd-direct-probe)$' <<<"$objects" | paste -sd' ' -)
  }
  # drop_temporary: removes the probe lanes and the probe pod (an earlier run killed before its own cleanup
  # leaves them); 0 when the listing afterwards succeeds and names none, else direct_left says what is left.
  drop_temporary() {
    b -n ztd-m3-b delete networkpolicy ztd-probe-backend-to-egress ztd-probe-backend-into-egress --ignore-not-found >/dev/null 2>&1
    b -n ztd-m3-b delete pod ztd-direct-probe --ignore-not-found --wait=true --timeout=120s >/dev/null 2>&1
    temporary_objects && [ -z "$direct_left" ]
  }
  temporary_objects
  found_before=${direct_left:-none}
  drop_temporary
  left_before=${direct_left:-none}
  # ztd-backend's own pod, by name: the probe carries its labels, so deploy/ztd-backend could resolve to it.
  # A Ready pod that is not terminating (during a rollout the list also holds the old one).
  backend_pod=$(b -n ztd-m3-b get pods -l 'app.kubernetes.io/name=ztd-backend,!ztd.facis.io/probe' -o json 2>/dev/null \
    | jq -r '[.items[] | select(.metadata.deletionTimestamp == null)
        | select(any(.status.conditions[]?; .type == "Ready" and .status == "True"))][0].metadata.name // empty')
  b -n ztd-m3-b apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: ztd-direct-probe
  labels: {app.kubernetes.io/name: ztd-backend, ztd.facis.io/probe: direct, spiffe.io/spire-managed-identity: "true"}
  annotations: {sidecar.istio.io/nativeSidecar: "true"}
spec:
  restartPolicy: Never
  serviceAccountName: ztd-connector-gateway
  readinessGates: [{conditionType: ztd.facis.io/never-an-endpoint}]
  containers:
    - name: probe
      image: $CURL_IMAGE
      command: [sleep, "600"]
      volumeMounts: [{name: tls, mountPath: /tls, readOnly: true}]
  volumes: [{name: tls, secret: {secretName: ztd-backend-client-tls}}]
EOF
  probe_up=0
  b -n ztd-m3-b wait --for=condition=ContainersReady pod/ztd-direct-probe --timeout=180s >/dev/null 2>&1 && probe_up=1
  direct_call "${backend_pod:-no-backend-pod} -c caller" backend-own-lanes
  d1_out=$direct_out d1_ok=0; refused "$direct_out" "$direct_refused" "$direct_rec" && d1_ok=1
  d2_out="probe not running" d2_ok=0
  if [ "$probe_up" = 1 ]; then
    direct_call "ztd-direct-probe -c probe" gateway-identity-own-lanes
    d2_out=$direct_out; refused "$direct_out" "$direct_refused" "$direct_rec" && d2_ok=1
  fi
  b -n ztd-m3-b apply -f - >/dev/null <<'EOF'
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: ztd-probe-backend-to-egress}
spec:
  podSelector: {matchLabels: {app.kubernetes.io/name: ztd-backend}}
  policyTypes: [Egress]
  egress: [{to: [{podSelector: {matchLabels: {app.kubernetes.io/name: atls-gateway, app.kubernetes.io/component: egress}}}], ports: [{protocol: TCP, port: 8080}]}]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: ztd-probe-backend-into-egress}
spec:
  podSelector: {matchLabels: {app.kubernetes.io/name: atls-gateway, app.kubernetes.io/component: egress}}
  policyTypes: [Ingress]
  ingress: [{from: [{podSelector: {matchLabels: {app.kubernetes.io/name: ztd-backend}}}], ports: [{protocol: TCP, port: 8080}]}]
EOF
  sleep 5
  d3_out="probe not running" d3_rec="" d3_ok=0
  if [ "$probe_up" = 1 ]; then
    direct_call "ztd-direct-probe -c probe" gateway-identity-lane
    d3_out=$direct_out d3_rec=$direct_rec
    [[ "$direct_out" == *"cert=yes"* ]] && [[ "$direct_out" == *"status=200"* ]] && [ -n "$direct_rec" ] && d3_ok=1
  fi
  direct_call "${backend_pod:-no-backend-pod} -c caller" backend-lane
  d4_out=$direct_out d4_ok=0; refused "$direct_out" "$direct_refused" "$direct_rec" && d4_ok=1
  drop_temporary
  left_after=${direct_left:-none}
  echo "direct-caller-refused: ztd-backend pod ${backend_pod:-none}; temporary lanes and probe found at the start ${found_before}, left after removing them ${left_before}, left at the end ${left_after}" >>"$EVID/calls.txt"
  [ -n "$backend_pod" ] && [ "$left_before" = none ] && [ "$left_after" = none ] \
    && [ "$d1_ok" = 1 ] && [ "$d2_ok" = 1 ] && [ "$d3_ok" = 1 ] && [ "$d4_ok" = 1 ]
  check $? "direct-caller-refused: zone B's ztd-backend calling the attested egress directly gets no answer and leaves no record at zone A's entry; with its own lanes the network refuses it (a pod with the zone gateway's account and ztd-backend's labels is refused too), and with a lane to the egress at both ends the egress's mesh rule does (that pod is then answered 200 and recorded)" \
    "ztd-backend pod ${backend_pod:-none}, temporary objects found at the start $found_before, left after removing them $left_before, left at the end $left_after; 1 ztd-backend, own lanes: $d1_out; 2 gateway identity, own lanes: $d2_out; 3 gateway identity, lane at both ends: $d3_out, entry record ${d3_rec:+recorded}; 4 ztd-backend, lane at both ends: $d4_out"
fi

# --- channel-recovers ---------------------------------------------------------------------------------------
old=$("$cz" -n "$cns" get pods -l "app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=egress,!ztd.facis.io/probe" -o jsonpath='{.items[*].metadata.name}')
"$cz" -n "$cns" delete pod -l "app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=egress,!ztd.facis.io/probe" --wait=true >/dev/null 2>&1
"$cz" -n "$cns" rollout status deploy/ztd-atls-gateway-egress --timeout=240s >/dev/null 2>&1
t3=$(now)
for _ in $(seq 1 60); do
  attested "$cz" "$cns" egress "$t3" | jq -e 'select(.decision == "started")' >/dev/null 2>&1 && break
  "$cz" -n "$cns" logs -l "app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=egress,!ztd.facis.io/probe" -c atls-gateway --tail=-1 2>/dev/null \
    | jq -e 'select(.decision == "started")' >/dev/null 2>&1 && break
  sleep 2
done
new=$("$cz" -n "$cns" get pods -l "app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=egress,!ztd.facis.io/probe" -o jsonpath='{.items[*].metadata.name}')
n3=$(nonce)
call ztd-connector-gateway "/echo?msg=after-cut-$n3"
[ "$status" = 200 ] && [[ "$body" == *"after-cut-$n3"* ]] && [ -n "$new" ] && [ "$new" != "$old" ]
first=$(jq -r '.binding // empty' <<<"$left" 2>/dev/null)
# shellcheck disable=SC2317,SC2329 # invoked through settle
established() { # BINDING ZONE NAMESPACE ROLE SINCE: the established decisions, of that binding when given
  local binding=$1; shift
  attested "$@" | jq -c --arg b "$binding" 'select(.decision == "established" and ($b == "" or .binding == $b))'
}
new_left=$(settle established "" "$cz" "$cns" egress "$t3")
new_binding=$(jq -r '.binding // empty' <<<"$new_left" 2>/dev/null)
new_right=""
[ -n "$new_binding" ] && new_right=$(settle established "$new_binding" "$ez" "$ens" ingress "$t3")
{ echo "$new_left"; echo "$new_right"; } >"$EVID/records-channel-recovers.jsonl"
[ "$status" = 200 ] && [[ "$body" == *"after-cut-$n3"* ]] && [ -n "$new" ] && [ "$new" != "$old" ] \
  && [ -n "$new_binding" ] && [ -n "$first" ] && [ "$new_binding" != "$first" ] && [ -n "$new_right" ] \
  && [ "$(jq -r .reason <<<"$new_left")" = mutual_attestation ] && [ "$(jq -r .reason <<<"$new_right")" = mutual_attestation ]
check $? "channel-recovers: with the attested egress pod replaced (its channels cut), the next request is answered 200 without a caller error, over a new channel recorded at both attested gateways" \
  "pods '$old' -> '$new', status ${status:-000}, body $body, first binding ${first:-none}, new egress ${new_left:-none}, new ingress ${new_right:-none}"

# --- role-isolation and a-b-again (b-a) ---------------------------------------------------------------------
if [ "$direction" = b-a ]; then
  # Both roles' pods of both zones under the shared account atls-gateway.
  accounts=""
  for z in a b; do
    zns=ztd-data; [ "$z" = b ] && zns=ztd-m3-b
    for role in ingress egress; do
      got=$("$z" -n "$zns" get pods -l "app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=$role,!ztd.facis.io/probe" \
        -o jsonpath='{range .items[*]}{.spec.serviceAccountName}{"\n"}{end}' 2>/dev/null | sort -u | paste -sd, -)
      accounts+="zone ${z^^} $role: ${got:-none}; "
      [ "$got" = atls-gateway ] || accounts+="(want atls-gateway) "
    done
  done
  # Both roles share the mesh identity sa/atls-gateway, which the entry's mesh rule admits: between them the
  # separation is by pod label at the network layer only (the entry's NetworkPolicy admits the ingress
  # role's pods, the lane to the entry is the ingress role's). A meshed pod beside an entry with the shared
  # account and one role's labels (and a label of its own), never Ready, so no Service of the attested
  # gateway routes to it, given no probe lane, calls the entry by its ClusterIP (no name to resolve) and
  # presents a listed client certificate, which the entry asks for, so a missing certificate is never read
  # as a drop. Zone B's entry in ztd-m3-b, which denies by default, is the check: with the egress role's
  # labels the network drops the pod (no answer, no record at the entry), with the ingress role's labels and
  # that role's own lanes, the control, it is answered and recorded; the two differ in the label alone, which
  # no mesh rule reads. Zone A's entry in ztd-data is recorded as the limit, not counted: the umbrella's
  # allow-intra-plane opens that namespace to every pod of the plane, so no layer separates the roles there.
  # role_probe ZONE NAMESPACE ROLE SECRET: sets probe_out, probe_meshed, probe_rec.
  role_probe() {
    local z=$1 ns=$2 role=$3 secret=$4 n t ip host rc
    "$z" -n "$ns" apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: ztd-$role-role-probe
  labels: {app.kubernetes.io/name: atls-gateway, app.kubernetes.io/component: $role, app.kubernetes.io/part-of: facis-zero-trust-demonstrator, ztd.facis.io/probe: role, spiffe.io/spire-managed-identity: "true"}
  annotations: {sidecar.istio.io/nativeSidecar: "true"}
spec:
  restartPolicy: Never
  serviceAccountName: atls-gateway
  readinessGates: [{conditionType: ztd.facis.io/never-an-endpoint}]
  containers:
    - name: probe
      image: $CURL_IMAGE
      command: [sleep, "600"]
      volumeMounts: [{name: tls, mountPath: /tls, readOnly: true}]
  volumes: [{name: tls, secret: {secretName: $secret}}]
EOF
    t=$(now); sleep 1
    n=$(nonce) host="ztd-edge.$ns.svc.cluster.local"
    ip=$("$z" -n "$ns" get service ztd-edge -o jsonpath='{.spec.clusterIP}' 2>/dev/null)
    probe_out="not running" probe_meshed=""
    if "$z" -n "$ns" wait --for=condition=ContainersReady "pod/ztd-$role-role-probe" --timeout=180s >/dev/null 2>&1; then
      probe_meshed=$("$z" -n "$ns" get pod "ztd-$role-role-probe" -o json | jq -r '[(.spec.initContainers // [])[], .spec.containers[] | .name] | join(",")')
      rc=0
      probe_out=$("$z" -n "$ns" exec "ztd-$role-role-probe" -c probe -- curl -sk -m 20 --resolve "$host:8443:$ip" \
        --cert /tls/tls.crt --key /tls/tls.key -o /dev/null -w 'status=%{http_code} time=%{time_total}s' \
        "https://$host:8443/echo?msg=$role-role-$n" 2>/dev/null) || rc=$?
      probe_out="${probe_out:-status=none} curl-exit=$rc"
    fi
    sleep 12   # the entry's access log is flushed on an interval
    probe_rec=$(hop_record "$n" zone_entry_records "$z" "$ns" "$t" | tail -1)
    # Gone before the next read of the role's records: a pod with the role's labels and no gateway
    # container would fail every read of the role's logs by label.
    "$z" -n "$ns" delete pod "ztd-$role-role-probe" --ignore-not-found --wait=true --timeout=120s >/dev/null 2>&1
    echo "role-isolation: zone ${z^^} $role-role pod in $ns (containers ${probe_meshed:-none}, no probe lane, $secret) -> $host:8443 by its ClusterIP: $probe_out, entry record: ${probe_rec:-none}" >>"$EVID/calls.txt"
  }
  # Zone B: the listed certificate of zone B's own zone gateway (beside the entry, in the list).
  role_probe b ztd-m3-b egress ztd-connector-gateway-client-tls
  b_egress_out=$probe_out b_egress_meshed=$probe_meshed b_egress_rec=$probe_rec
  role_probe b ztd-m3-b ingress ztd-connector-gateway-client-tls
  b_ingress_out=$probe_out b_ingress_meshed=$probe_meshed b_ingress_rec=$probe_rec
  # Zone A: the listed certificate entry-not-reachable copied beside zone A's entry.
  role_probe a ztd-data egress ztd-probe-client-tls
  a_egress_out=$probe_out a_egress_rec=$probe_rec
  role_probe a ztd-data ingress ztd-probe-client-tls
  a_ingress_out=$probe_out a_ingress_rec=$probe_rec
  limit="zone A's entry (ztd-data, the limit, not counted): egress-role probe $a_egress_out, entry record $([ -n "$a_egress_rec" ] && echo yes || echo none); ingress-role control $a_ingress_out, entry record $([ -n "$a_ingress_rec" ] && echo yes || echo none)"
  echo "role-isolation: $accounts" >>"$EVID/calls.txt"
  echo "role-isolation: $limit" >>"$EVID/calls.txt"
  [[ "$accounts" != *want* ]] && [[ "$b_egress_meshed" == *istio-proxy* ]] && [[ "$b_egress_out" == *"status=000"* ]] && [ -z "$b_egress_rec" ] \
    && [[ "$b_ingress_meshed" == *istio-proxy* ]] && [[ "$b_ingress_out" == *"status=200"* ]] && [ -n "$b_ingress_rec" ]
  check $? "role-isolation: both attested roles' pods run under the shared account atls-gateway in both zones; beside zone B's entry (ztd-m3-b, default deny), with no probe lane and a listed client certificate, a meshed pod with that account and the egress role's labels gets no answer and leaves no record (the network drops it; the entry's mesh rule admits the account), and the same pod with the ingress role's labels is answered and recorded; zone A's entry recorded as the limit" \
    "${accounts}zone B egress-role probe (containers ${b_egress_meshed:-none}) $b_egress_out, entry record ${b_egress_rec:-none}; zone B ingress-role control (containers ${b_ingress_meshed:-none}) $b_ingress_out, entry record ${b_ingress_rec:-none}; $limit"

  # A -> B once more, after everything B -> A did.
  n4=$(nonce)
  a -n ztd-data exec deploy/ztd-caller -c caller -- curl -s -m 60 -i "http://ztd-connector-gateway:8080/echo?msg=a-b-again-$n4" 2>/dev/null \
    | tr -d '\r' >"$EVID/answer" || true
  ab_status=$(sed -n '1s/^HTTP[^ ]* \([0-9]*\).*/\1/p' "$EVID/answer") ab_body=$(sed '1,/^$/d' "$EVID/answer" | head -c 300)
  echo "zone A ztd-connector-gateway /echo?msg=a-b-again-$n4: ${ab_status:-000} $ab_body" >>"$EVID/calls.txt"
  [ "$ab_status" = 200 ] && [[ "$ab_body" == *"a-b-again-$n4"* ]]
  check $? "a-b-again: after B -> A, zone A's caller -> ztd-connector-gateway -> channel -> zone B's ztd-edge -> Participant is still answered 200" \
    "status ${ab_status:-000}, body $ab_body"
fi

# --- records -------------------------------------------------------------------------------------------------
# The last request's records, waited for as the first request's were, before the run's records are read.
settle hop_record "$n3" envoy_records ztd-connector-gateway "$started" >/dev/null
settle hop_record "$n3" entry_records "$started" >/dev/null
for gw in "${gateways[@]}"; do envoy_records "$gw" "$started" >"$EVID/records-$gw.jsonl"; done
entry_records "$started" >"$EVID/records-ztd-edge.jsonl"
allow_events "$started" >"$EVID/decisions-allow-list.jsonl"
attested "$cz" "$cns" egress "$started" >"$EVID/decisions-$cz-egress.jsonl"
attested "$ez" "$ens" ingress "$started" >"$EVID/decisions-$ez-ingress.jsonl"
# --- other-role-unchanged-detects (b-a, last: after the run's records are read) -------------------------------
# The comparison of other-role-unchanged, run again on two changes it must report: first zone A's zone
# gateway pod replaced (its pooled connections to zone A's attested egress dropped, the A -> B role pods
# untouched, so the A -> B calls open new channels), then zone B's attested ingress pod replaced.
if [ "$direction" = b-a ]; then
  a -n ztd-data delete pod -l app.kubernetes.io/name=ztd-connector-gateway --wait=true >/dev/null 2>&1
  a -n ztd-data rollout status deploy/ztd-connector-gateway --timeout=240s >/dev/null 2>&1
  other_role_state; drop_rc=$? drop_detail=$orc_detail
  echo "other-role-unchanged-detects: A -> B connections dropped: $drop_detail" >>"$EVID/calls.txt"
  b -n ztd-m3-b delete pod -l "app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=ingress,!ztd.facis.io/probe" --wait=true >/dev/null 2>&1
  b -n ztd-m3-b rollout status deploy/ztd-atls-gateway-ingress --timeout=240s >/dev/null 2>&1
  other_role_state; repl_rc=$? repl_detail=$orc_detail
  echo "other-role-unchanged-detects: zone B ingress pod replaced: $repl_detail" >>"$EVID/calls.txt"
  [ "$drop_rc" -ne 0 ] && [ "$repl_rc" -ne 0 ]
  check $? "other-role-unchanged-detects: the comparison of other-role-unchanged reports the A -> B connections dropped (role pods unchanged) and zone B's attested ingress pod replaced" \
    "dropped: $drop_detail; replaced: $repl_detail"
fi
rm -f "$EVID/answer"
redact "$EVID"/*.jsonl "$EVID/calls.txt" "$EVID/verdict.txt"
jq -n --arg started "$started" --arg ended "$(now)" --arg commit "$(git rev-parse HEAD)" --arg direction "$direction" \
  --argjson dirty "$([ -z "$(git status --porcelain)" ] && echo false || echo true)" \
  --arg k8s "$(a version -o json 2>/dev/null | jq -r .serverVersion.gitVersion)" --arg kind_node "$KIND_NODE_IMAGE" \
  --arg envoy "$ENVOY_IMAGE" --arg images "${IMAGES:-}" --argjson failures "$failures" \
  '{proof: "verify-connector-channel", direction: $direction, started: $started, ended: $ended, commit: $commit, dirty: $dirty,
    kubernetes: $k8s, kind_node_image: $kind_node, envoy: $envoy, images: $images, failures: $failures}' >"$EVID/environment.json"
if [ "$failures" -eq 0 ]; then echo "verdict: all checks passed" | tee -a "$EVID/verdict.txt"
else echo "verdict: $failures check(s) failed" | tee -a "$EVID/verdict.txt"; fi
exit "$failures"
