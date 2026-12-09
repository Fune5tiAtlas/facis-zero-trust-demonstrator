#!/usr/bin/env bash
# The tampered-measurement scenario (docs/scenarios.md, "Tamper") with the hook's worker run by hand
# from this machine, through scripts/scenario-tamper/by-hand.sh, on the two kind zones a
# `KEEP=1 scripts/verify-atls-gateway/verify.sh --kind --out DIR` leaves behind. train-tamper-hook.sh,
# beside this script, runs the worker inside ORCE; here nothing of ORCE is installed, the worker
# reaches the list's write API through a port-forward, the writer's Lease through zone B's kubeconfig
# and the verifying gateway through zone A's, and another operator restores.
#
#   resolver   the TSPA and TCR stand-ins as one pod, ztd-mgmt/tcr in zone A, as train-tamper.sh sets
#              them up, the TSPA's port a mesh port of that pod on which only the writer's identity
#              is authorised: no workload of the run has it, and a mesh workload's request is refused
#   baseline   zone B's gateway measurement record, published by scripts/train-publish/publish.sh
#   train on   zone A's ztd-atls-gateway upgraded with train {tcr, ttlSeconds: TTL}
#   writer     in zone B, as on the zones: the writer's Deployment as its chart names it, scaled to no
#              pod, which says which list is written and through which addresses; its Lease and
#              checkpoint; and the real scripts/train-writer/writer.py run from here, one pass at a time
#   by hand    by-hand.sh with zone A's and zone B's kubeconfigs. The stand-in TSPA runs in zone A's
#              cluster, so the forwards are pointed there (TAMPER_TSPA_KUBECONFIG); on the zones the
#              TSPA is in zone B and that setting is left out
#   checks     the preflight says a tamper could start and changes nothing; with the two kubeconfigs
#              exchanged, with the wrong word typed and without the client's secret nothing is written;
#              the tamper takes the Lease from the live writer in zone B and the list is read back; a
#              second tamper is refused; the writer passes with not-leader; the next A -> B call is
#              refused CHAN-MEASUREMENT-MISMATCH with nothing reaching zone B's echo; another operator
#              restores, and the record names both; the next A -> B call is answered; the Lease is
#              released and taken by the writer again; no forward is left behind
#   interrupts a tamper stopped by an interrupt (Ctrl-C) while it waits out the live writer, before its
#              write, leaves nothing; one stopped inside the cache window, after its write, leaves the
#              tamper recorded, and a restore puts the baseline back
#
#   scripts/verify-atls-gateway/train-tamper-by-hand.sh --out DIR
#       DIR is the kept run's directory; the records go to DIR/train-tamper-by-hand/. TTL (default 10)
#       is the gateway's cache window in seconds, and the worker waits TTL + 2. QUIET (default 90) is
#       the worker's wait after taking the Lease from a live writer: the writer's own figure.
#
# Only for the kept kind clusters, and only for a kept run that train-tamper.sh and
# train-tamper-hook.sh have not used. The guard is theirs: before anything is written or changed the
# script refuses (125) unless DIR is a verify-atls-gateway run's and, for each zone, kubeconfig-<zone>
# has the context kind-ztd-atls-<zone> and every node the API server lists is that kind cluster's.
#
# Needs kubectl, helm 4, jq, go, curl, openssl, python3 with PyYAML, sha256sum, bash 4 or later.
# Leaves the stand-ins, the writer's objects and zone A's train block in place; the clusters are the
# caller's to remove. Exit status: the number of failed checks; 125 refused or the set-up failed.
# Each check passes the status of the condition just before it (SC2319).
# shellcheck disable=SC2319
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
# shellcheck source=scripts/tools/pins.env disable=SC1091
. scripts/tools/pins.env

die() { echo "train-tamper-by-hand: $*" >&2; exit 125; }
dir=""
while [ $# -gt 0 ]; do
  case "$1" in
    --out) dir=${2:-}; shift 2 ;;
    *) die "unknown argument: $1" ;;
  esac
done
[ -n "$dir" ] && [ -f "$dir/kubeconfig-a" ] && [ -f "$dir/kubeconfig-b" ] && [ -f "$dir/zone-a.yaml" ] && [ -f "$dir/environment.json" ] \
  || die "--out must be a kept verify-atls-gateway run directory (kubeconfig-a, kubeconfig-b, zone-a.yaml, environment.json)"
dir=$(cd "$dir" && pwd)
out=$dir/train-tamper-by-hand
[ ! -e "$out" ] || die "$out exists"
for tool in kubectl helm jq go curl openssl python3 sha256sum; do command -v "$tool" >/dev/null || die "$tool is required"; done
k() { local z=$1; shift; kubectl --kubeconfig "$dir/kubeconfig-$z" "$@"; }

# --- 0. refuse to touch what is not a kept run ------------------------------------------------------------
# Nothing is written and nothing is changed before this holds, and what cannot be read is refused.
[ "$(jq -r '.proof // empty' "$dir/environment.json" 2>/dev/null)" = verify-atls-gateway ] \
  || die "refused: $dir/environment.json is not a verify-atls-gateway run's"
for z in a b; do
  cluster=ztd-atls-$z
  context=$(k "$z" config current-context 2>/dev/null) || context=""
  [ "$context" = "kind-$cluster" ] || die "refused: kubeconfig-$z has the context '${context:-none}', not kind-$cluster"
  nodes=$(k "$z" get nodes -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.spec.providerID}{"\n"}{end}' 2>/dev/null) \
    && [ -n "$nodes" ] || die "refused: zone $z's nodes could not be read through kubeconfig-$z"
  while read -r node id; do
    [[ "$id" =~ ^kind://[a-z]+/$cluster/ ]] \
      || die "refused: kubeconfig-$z reaches the node $node (provider ID '${id:-none}'), not one of kind cluster $cluster"
  done <<<"$nodes"
  # The kept run's own resolver is applied by kubectl; one that Helm manages is a zone's (deployment/helm/tcr).
  owner=$(k "$z" -n ztd-mgmt get deployment ztd-tcr --ignore-not-found \
    -o jsonpath='{.metadata.labels.app\.kubernetes\.io/managed-by}{.metadata.annotations.meta\.helm\.sh/release-name}' 2>/dev/null) \
    || die "refused: zone $z's resolver could not be read"
  [ -z "$owner" ] || die "refused: zone $z's ztd-mgmt/ztd-tcr is managed by Helm ($owner)"
  releases=$(k "$z" get secrets --all-namespaces -l owner=helm,name=ztd-tcr -o name 2>/dev/null) \
    || die "refused: zone $z has Helm releases that could not be read"
  [ -z "$releases" ] || die "refused: zone $z has a Helm release named ztd-tcr"
done
[ ! -e "$dir/train-tamper" ] || die "refused: train-tamper.sh already ran on this kept run; this script needs one it has not changed"
[ ! -e "$dir/train-tamper-hook" ] || die "refused: train-tamper-hook.sh already ran on this kept run; this script needs one it has not changed"

ttl=${TTL:-10}
hook_ttl=$((ttl + 2))
quiet=${QUIET:-90}
mkdir -p "$out"
work=$(mktemp -d)
pids=()
# shellcheck disable=SC2329 # invoked by the EXIT trap
cleanup() { for p in "${pids[@]:-}"; do [ -z "$p" ] || kill "$p" 2>/dev/null || true; done; rm -rf "$work"; }
trap cleanup EXIT

step() { echo; echo "== $*"; }
failures=0
check() { # STATUS NAME DETAIL
  if [ "$1" -eq 0 ]; then echo "PASS  $2" | tee -a "$out/verdict.txt"
  else echo "FAIL  $2: $3" | tee -a "$out/verdict.txt"; failures=$((failures + 1)); fi
}
free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
nonce() { openssl rand -hex 6; }
started=$(now)
fw=train-tamper.kind.local
tcr=http://tcr.ztd-mgmt.svc.cluster.local:8087
tspa_in_cluster=http://tspa.ztd-mgmt.svc.cluster.local:16003
trust_domain=$(k a -n istio-system get configmap istio -o jsonpath='{.data.mesh}' | sed -n 's/^trustDomain: *//p')
[ -n "$trust_domain" ] || die "zone A: the mesh's trust domain could not be read"
lease=train-writer-$fw

# --- 1. the records -----------------------------------------------------------------------------------
step "Zone B's gateway measurement record, from deployment/attestation/zone-b.json, and the values of the run"
scripts/attestation-provision/sign.sh --build-tools "$work/bin" >/dev/null
gateway_ref="kind-registry-atls:5000/atls-gateway@$(jq -r '.images["atls-gateway"]' "$dir/environment.json")"
commit=$(git rev-parse HEAD)
"$work/bin/attestation-provision" record --zone deployment/attestation/zone-b.json --component atls-gateway \
  --image "$gateway_ref" --identity spiffe://zone-b/gateway --commit "$commit" >"$out/record-b-baseline.json" \
  || die "attestation-provision record failed"
baseline_b=$(jq -r .measurement.value "$out/record-b-baseline.json")
tampered=$(printf 'facis-ztd train-tamper-by-hand %s' "$(openssl rand -hex 8)" | sha256sum | cut -c1-64)
echo "zone b baseline ${baseline_b:0:16}…, tampered ${tampered:0:16}…"

# --- 2. the resolver in zone A, its TSPA closed to the mesh --------------------------------------------
step "The TSPA and TCR stand-ins in zone A (ztd-mgmt/tcr), the TSPA's port authorised for the writer's identity only"
if k a -n ztd-mgmt get deployment ztd-tcr >/dev/null 2>&1; then
  k a -n ztd-mgmt delete deployment ztd-tcr --cascade=foreground --wait --timeout=120s >/dev/null \
    || die "zone A: the kept run's resolver was not removed"
fi
secret=$(openssl rand -hex 16)
(umask 077; printf '%s\n' "$secret" >"$work/client-secret")
k a -n ztd-mgmt create secret generic train-standins --from-literal=secret="$secret" >/dev/null
k a -n ztd-mgmt create configmap train-standins --from-file=scripts/train-publish/fake_tspa.py \
  --from-file=scripts/train-publish/tsp-schema.json --from-file=scripts/train-resolve/fake_tcr.py >/dev/null
k a -n ztd-mgmt apply -f - >/dev/null <<EOF
apiVersion: v1
kind: ServiceAccount
metadata: {name: tcr}
automountServiceAccountToken: false
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: tcr}
spec:
  selector: {matchLabels: {app.kubernetes.io/name: tcr}}
  template:
    metadata:
      labels: {app.kubernetes.io/name: tcr, spiffe.io/spire-managed-identity: "true"}
      annotations: {sidecar.istio.io/nativeSidecar: "true"}
    spec:
      serviceAccountName: tcr
      automountServiceAccountToken: false
      securityContext: {runAsNonRoot: true, runAsUser: 65532, runAsGroup: 65532, seccompProfile: {type: RuntimeDefault}}
      containers:
        - name: tspa
          image: $PYTHON_IMAGE
          command: [python3, /app/fake_tspa.py, --bind, 0.0.0.0, --port, "16003", --log, /logs/tspa.jsonl]
          env:
            - {name: PYTHONDONTWRITEBYTECODE, value: "1"}
            - {name: FAKE_TSPA_SECRET, valueFrom: {secretKeyRef: {name: train-standins, key: secret}}}
          ports: [{name: tspa, containerPort: 16003}]
          volumeMounts: [{name: app, mountPath: /app, readOnly: true}, {name: logs, mountPath: /logs}]
          securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
        - name: tcr
          image: $PYTHON_IMAGE
          command: [python3, /app/fake_tcr.py, --bind, 0.0.0.0, --port, "8087", --tspa, "http://127.0.0.1:16003/tspa-service",
                    --pointer, "zone-b=$fw", --log, /logs/tcr.jsonl]
          env: [{name: PYTHONDONTWRITEBYTECODE, value: "1"}]
          ports: [{name: http, containerPort: 8087}]
          readinessProbe: {httpGet: {path: /actuator/health, port: 8087}}
          volumeMounts: [{name: app, mountPath: /app, readOnly: true}, {name: logs, mountPath: /logs}]
          securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
      volumes:
        - {name: app, configMap: {name: train-standins}}
        - {name: logs, emptyDir: {}}
---
apiVersion: v1
kind: Service
metadata: {name: tcr}
spec: {selector: {app.kubernetes.io/name: tcr}, ports: [{name: http, port: 8087, targetPort: 8087}]}
---
apiVersion: v1
kind: Service
metadata: {name: tspa}
spec: {selector: {app.kubernetes.io/name: tcr}, ports: [{name: http-tspa, port: 16003, targetPort: 16003}]}
---
# The lane a zone gives the list's write API: the writer's identity, and no other, on the TSPA's
# port. No workload of this run has that identity, so the mesh admits nobody to the port.
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata: {name: train-tamper-by-hand-writer-to-tspa}
spec:
  selector: {matchLabels: {app.kubernetes.io/name: tcr}}
  action: ALLOW
  rules:
    - from: [{source: {principals: ["$trust_domain/ns/ztd-train-writer/sa/train-writer"]}}]
      to: [{operation: {ports: ["16003"]}}]
EOF
k a -n ztd-mgmt rollout status deploy/tcr --timeout=300s >/dev/null || die "zone A: the stand-in pod is not ready"

port=$(free_port)
k a -n ztd-mgmt port-forward deploy/tcr "$port:16003" >"$work/port-forward.log" 2>&1 &
pids+=($!)
for _ in $(seq 1 30); do curl -sf -m 2 -o /dev/null "http://127.0.0.1:$port/tspa-service/actuator/health" && break; sleep 1; done
# The script's own way to the stand-in, for the baseline and for looking at the list. by-hand.sh is
# given none of it (it is run without these variables) and makes its own.
own_tspa="http://127.0.0.1:$port/tspa-service"
code=$(curl -sS -o /dev/null -w '%{http_code}' -X PUT -H 'Authorization: Bearer enrolltf-token' -H 'Content-Type: application/json' \
  --data-binary '{"TrustServiceStatusList":{"FrameworkInformation":{"FrameworkName":{"Name":"'"$fw"'"}}}}' "$own_tspa/tspa/v1/init/json/$fw/trust-list")
[ "$code" = 200 ] || [ "$code" = 201 ] || die "the trust list was not created ($code)"
# publish ACTION RECORD: the pipeline's publisher, from outside the hook; rc set.
rc=0
publish() {
  rc=0
  TSPA_URL=$own_tspa TSPA_FRAMEWORK=$fw OIDC_TOKEN_URL="http://127.0.0.1:$port/realms/test/protocol/openid-connect/token" \
    OIDC_CLIENT_ID=publisher OIDC_CLIENT_SECRET=$secret \
    scripts/train-publish/publish.sh "$1" --record "$2" --out "$work/publish" >>"$out/publish-outside-the-hook.txt" 2>&1 || rc=$?
}
# published: the TEEM-sha256 values the public list holds for zone B's gateway.
published() {
  curl -sS -m 10 "$own_tspa/tspa/v1/$fw/trust-list" | jq -c '[.TrustServiceStatusList.TrustServiceProviderList.TrustServiceProvider[]?
    | select(any(.TSPServices.TSPService[]?; .ServiceTypeIdentifier == "spiffe://zone-b/gateway"))
    | .TSPInformation.TSPCertificationList.TSPCertification[]? | select(.Type == "TEEM-sha256") | .Value] | sort'
}
# tspa_log: the stand-in's request log; writes: how many of its requests changed the list's entries.
tspa_log() { k a -n ztd-mgmt exec deploy/tcr -c tspa -- cat /logs/tspa.jsonl 2>/dev/null || true; }
writes() { tspa_log | jq -r 'select((.method == "PUT" or .method == "PATCH" or .method == "DELETE") and (.path | test("/trust-list/tsp"))) | .method' | wc -l | tr -d ' '; }

step "The baseline: zone B's gateway measurement published"
publish publish "$out/record-b-baseline.json"
[ "$rc" = 0 ] || die "the baseline was not published (publish.sh exit $rc)"
[ "$(published)" = "[\"$baseline_b\"]" ] || die "zone B's published set is not the baseline: $(published)"

# --- 3. zone A's TRAIN check on -------------------------------------------------------------------------
step "Zone A's attested gateway with the TRAIN check on (tcr $tcr, ttlSeconds $ttl)"
python3 - "$dir/zone-a.yaml" "$out/zone-a.yaml" "$tcr" "$ttl" <<'PY'
import sys, yaml
zone = yaml.safe_load(open(sys.argv[1]))
zone["atlsGateway"]["values"]["train"] = {"enabled": True, "tcr": sys.argv[3], "ttlSeconds": int(sys.argv[4])}
yaml.safe_dump(zone, open(sys.argv[2], "w"), sort_keys=False)
PY
# verify.sh's startup tamper patched this ConfigMap with kubectl, which then owns its data: Helm's
# server-side apply would conflict on it. Removed, the release recreates it.
k a -n ztd-data delete configmap ztd-atls-gateway-attestation --ignore-not-found >/dev/null
ZONE_VALUES="$out/zone-a.yaml" KUBE_CONTEXT=kind-ztd-atls-a KUBECONFIG="$dir/kubeconfig-a" \
  scripts/install-zone/install.sh install ztd-atls-gateway >"$out/install-a.txt" 2>&1 || { tail -5 "$out/install-a.txt" >&2; die "zone A: the upgrade failed"; }
for role in ingress egress; do
  k a -n ztd-data rollout status "deploy/ztd-atls-gateway-$role" --timeout=300s >/dev/null || die "zone A: the $role did not roll out"
done
cfg=$(k a -n ztd-data get configmap ztd-atls-gateway-egress -o jsonpath='{.data.gateway\.json}')
[ "$(jq -cS .train <<<"$cfg")" = "{\"resolveTimeoutSeconds\":5,\"tcr\":\"$tcr\",\"ttlSeconds\":$ttl}" ] || die "zone A's egress has no train block: $(jq -c .train <<<"$cfg")"

# --- 4. the writer, in zone B ---------------------------------------------------------------------------
step "The writer in zone B: its Deployment scaled to no pod, its Lease and checkpoint; writer.py from here"
k b get namespace ztd-train-writer >/dev/null 2>&1 || k b create namespace ztd-train-writer >/dev/null \
  || die "zone B: the namespace ztd-train-writer could not be made"
k b -n ztd-train-writer apply -f - >/dev/null <<EOF || die "zone B: the writer's objects were not accepted"
apiVersion: coordination.k8s.io/v1
kind: Lease
metadata: {name: $lease}
spec: {}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: $lease}
---
# What by-hand.sh reads: which list the writer writes, and through which addresses.
apiVersion: apps/v1
kind: Deployment
metadata: {name: train-writer}
spec:
  replicas: 0
  selector: {matchLabels: {app.kubernetes.io/name: train-writer}}
  template:
    metadata:
      labels: {app.kubernetes.io/name: train-writer}
    spec:
      automountServiceAccountToken: false
      securityContext: {runAsNonRoot: true, runAsUser: 65532, runAsGroup: 65532, seccompProfile: {type: RuntimeDefault}}
      containers:
        - name: writer
          image: $PYTHON_IMAGE
          command: [python3, -c, "import time; time.sleep(3600)"]
          env:
            - {name: TRAIN_FRAMEWORK, value: "$fw"}
            - {name: TSPA_URL, value: "$tspa_in_cluster/tspa-service"}
            - {name: OIDC_TOKEN_URL, value: "$tspa_in_cluster/realms/test/protocol/openid-connect/token"}
          securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
EOF
api_port=$(free_port)
k b proxy --port "$api_port" >"$work/proxy.log" 2>&1 &
pids+=($!)
for _ in $(seq 1 30); do curl -sf -m 2 -o /dev/null "http://127.0.0.1:$api_port/version" && break; sleep 1; done
# writer NAME: one pass of the real writer against zone B's Lease. Nothing stands for GitHub in this
# proof, so a pass that holds the Lease ends at its first read of the repository; a pass that does
# not hold it ends before, with not-leader. Its log is the record.
writer() {
  KUBERNETES_API="http://127.0.0.1:$api_port" TRAIN_WRITER_NAMESPACE=ztd-train-writer TRAIN_FRAMEWORK=$fw \
    TRAIN_WRITER_HOLDER=train-writer-kind TRAIN_WRITER_STATE_DIR="$work/writer-state" \
    UPSTREAM_REPO=example/upstream MIRROR_REPO=example/mirror GITHUB_API=http://127.0.0.1:9 TRAIN_WRITER_RETRY_ATTEMPTS=1 \
    python3 scripts/train-writer/writer.py once >"$out/writer-$1.jsonl" 2>"$work/writer-$1.err"
}
lease_holder() { k b -n ztd-train-writer get lease "$lease" -o jsonpath='{.spec.holderIdentity}'; }

# --- 5. the worker by hand ------------------------------------------------------------------------------
# byhand NAME TYPED ARGS…: by-hand.sh as the operator runs it, with only the settings an operator gives
# it: the two kubeconfigs, the record, the client and the state directory. TYPED is what is typed at
# its question. Its output is kept as by-hand-NAME.txt, local paths replaced; rc is its exit status.
state=$work/state
kube_a=$dir/kubeconfig-a; kube_b=$dir/kubeconfig-b
client_id=publisher; client_secret_file=$work/client-secret
byhand_env() {  # the operator's settings, and none of this script's own, as the command line cmd
  cmd=(env -u TSPA_URL -u TSPA_FRAMEWORK -u OIDC_TOKEN_URL -u OIDC_CLIENT_SECRET -u TRAIN_FRAMEWORK -u TAMPER_LEASE
    ZONE_A_KUBECONFIG="$kube_a" ZONE_B_KUBECONFIG="$kube_b" TAMPER_TSPA_KUBECONFIG="$dir/kubeconfig-a"
    TAMPER_RECORD="$out/record-b-baseline.json" OIDC_CLIENT_ID="$client_id" OIDC_CLIENT_SECRET_FILE="$client_secret_file"
    TAMPER_STATE_DIR="$state" TAMPER_TTL_SECONDS="$hook_ttl" TAMPER_LEASE_QUIET_SECONDS="$quiet")
}
keep() { sed -e "s#$dir#<kept run>#g" -e "s#$work#<work>#g" -e "s#$root#<repository>#g" "$work/byhand.out" >"$out/by-hand-$1.txt"; }
byhand() {
  local name=$1 typed=$2
  shift 2
  rc=0
  byhand_env
  printf '%s\n' "$typed" | "${cmd[@]}" scripts/scenario-tamper/by-hand.sh "$@" >"$work/byhand.out" 2>&1 || rc=$?
  keep "$name"
}
# byhand_interrupted NAME MARKER ARGS…: the same call in a process group of its own with the interrupt
# signal at its default, as a terminal starts it, and that signal sent to the whole group, as Ctrl-C
# does, two seconds after a line with MARKER is printed.
byhand_interrupted() {
  local name=$1 marker=$2 pid
  shift 2
  rc=0
  byhand_env
  "${cmd[@]}" python3 -c 'import os, signal, sys
os.setpgrp()
signal.signal(signal.SIGINT, signal.SIG_DFL)
os.execvp(sys.argv[1], sys.argv[1:])' scripts/scenario-tamper/by-hand.sh "$@" >"$work/byhand.out" 2>&1 </dev/null &
  pid=$!
  for _ in $(seq 1 240); do
    grep -q -- "$marker" "$work/byhand.out" && break
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.5
  done
  sleep 2
  kill -INT -- "-$pid" 2>/dev/null || true
  wait "$pid" || rc=$?
  keep "$name"
}
result() { sed -n 's/^RESULT_JSON=//p' "$work/byhand.out" | tail -1; }
events() { sed -n 's/^EVENT_JSON=//p' "$work/byhand.out" | jq -cs .; }
# job: the worker's events and result of the last by-hand call, as one object.
job() {
  local r
  r=$(result); [ -n "$r" ] || r=null
  jq -cn --argjson events "$(events)" --argjson result "$r" '{events: $events, result: $result}'
}
locked() { TAMPER_STATE_DIR="$state" scripts/scenario-tamper/by-hand.sh status | sed -n 's/^RESULT_JSON=//p' | jq -r '.data.locked'; }
# held: the status of the tamper this machine holds, or nothing.
held() { TAMPER_STATE_DIR="$state" scripts/scenario-tamper/by-hand.sh status | sed -n 's/^RESULT_JSON=//p' | jq -r '.data.tamper.status // empty'; }
# forwards: the port-forwards open towards the two zones; the script's own is one.
forwards() { pgrep -f "kubectl --kubeconfig $dir/kubeconfig-[ab] .*port-forward" | wc -l | tr -d ' '; }

# --- 6. the calls -----------------------------------------------------------------------------------------
# From here a check that does not hold is counted, not fatal.
set +e
# call ZONE MSG: the zone's caller through its egress; prints "<status> <body>".
call() {
  k "$1" -n ztd-data exec deploy/ztd-caller -c caller -- \
    curl -s -m 20 -o /dev/stderr -w '%{http_code}' "http://ztd-atls-gateway-egress:8080/echo?msg=$2" 2>"$work/body" || true
  printf ' %s' "$(tr -d '\n' <"$work/body" | head -c 200)"
}
# decisions ZONE ROLE SINCE: the role's decisions since a time, from every pod of it.
decisions() {
  k "$1" -n ztd-data logs -l "app.kubernetes.io/name=atls-gateway,app.kubernetes.io/component=$2" -c atls-gateway \
    --since-time="$3" --tail=-1 2>/dev/null | grep '^{' || true
}
echo_has() { k b -n ztd-data logs deploy/ztd-echo -c echo --since-time="$started" 2>/dev/null | grep -c -- "$1" || true; }
# untouched: the list, its write count, the Lease's holder and the scenario lock as they were.
untouched() { [ "$(published)" = "$set_before" ] && [ "$(writes)" = "$writes_before" ] && [ "$(lease_holder)" = "$holder_before" ] && [ "$(locked)" = false ]; }

sleep 5
step "Accepted: the published baseline, before anything is run by hand"
t=$(now); sleep 1; n=accepted-$(nonce)
result_call=$(call a "$n"); echo "zone a -> zone b, baseline published: $result_call" | tee -a "$out/calls.txt"
sleep 3
est=$(decisions a egress "$t" | jq -c 'select(.decision == "established")' | tail -1)
echo "$est" >"$out/established-accepted.json"
[[ "$result_call" == 200\ * ]] && [[ "$result_call" == *"$n"* ]] && [ "$(echo_has "$n")" -ge 1 ] \
  && jq -e '.peer == "spiffe://zone-b/gateway" and .train.expectedCount == 1 and (.train.entryUUID | length > 0)' <<<"$est" >/dev/null
check $? "accepted: with zone B's baseline published, the A -> B call was answered 200 by zone B's echo, and zone A's egress recorded established with the TRAIN entry (expectedCount 1)" \
  "result $result_call, echo lines $(echo_has "$n"), egress $est"

step "The list's write API is closed to the mesh"
code=$(k a -n ztd-data exec deploy/ztd-caller -c caller -- curl -s -m 8 -o /dev/null -w '%{http_code}' "$tspa_in_cluster/tspa-service/tspa/v1/$fw/trust-list" 2>/dev/null)
[ -n "$code" ] && [ "$code" != 200 ]
check $? "closed to the mesh: a mesh workload's request to the TSPA's port is not answered ($code); the worker reaches the port through a port-forward, as on a zone whose lane admits the writer only" "status '$code'"

step "The preflight: what it reads, and that it changes nothing"
set_before=$(published); writes_before=$(writes); holder_before=$(lease_holder)
byhand preflight "" preflight
[ "$rc" = 0 ] && [ "$(tail -1 "$work/byhand.out")" = "preflight: a tamper could start" ] && ! grep -q '^no  ' "$work/byhand.out" \
  && grep -q "^ok  the list: framework $fw, TSPA $tspa_in_cluster/tspa-service, .*(the writer ztd-train-writer/train-writer in zone B)" "$work/byhand.out" \
  && grep -q "^ok  the writer's Lease ztd-train-writer/$lease in zone B: no holder" "$work/byhand.out" \
  && grep -q "^ok  the TSPA answers from here: 200" "$work/byhand.out" \
  && grep -q "^ok  the public list .* holds one entry for gateway-b with one value, the record's" "$work/byhand.out" \
  && grep -q "^ok  zone A's verifying gateway: [1-9]" "$work/byhand.out" && untouched && [ "$(forwards)" = 1 ]
check $? "preflight: by-hand.sh read the list's framework and addresses from the writer's Deployment in zone B, its Lease, the record, the list through its own forwards, and zone A's gateway and caller, said a tamper could start, changed nothing and left no forward open" \
  "exit $rc: $(tr '\n' '|' <"$out/by-hand-preflight.txt" | cut -c1-900)"
kube_a=$dir/kubeconfig-b; kube_b=$dir/kubeconfig-a
byhand preflight-exchanged "" preflight
kube_a=$dir/kubeconfig-a; kube_b=$dir/kubeconfig-b
[ "$rc" = 1 ] && grep -q '^no  the writer ztd-train-writer/train-writer cannot be read in zone B' "$work/byhand.out" \
  && grep -q "would not start$" "$work/byhand.out" && untouched && [ "$(forwards)" = 1 ]
check $? "exchanged kubeconfigs: with zone A's file given as zone B's, the preflight finds no writer there and says a tamper would not start; nothing changed" \
  "exit $rc: $(grep -E '^no  |^preflight' "$out/by-hand-preflight-exchanged.txt" | tr '\n' '|' | cut -c1-600)"

step "Refused by by-hand.sh before the worker runs"
byhand not-confirmed "yes" tamper --measurement "$tampered" --operator demo-operator --subject sub-demo-operator --request-id not-confirmed
[ "$rc" = 2 ] && grep -q 'not confirmed: nothing was written' "$work/byhand.out" && [ -z "$(result)" ] && untouched && [ "$(forwards)" = 1 ]
check $? "not confirmed: a tamper whose question is answered with another word than the framework's name ends before the worker runs; the list, its write count, the Lease and the lock are as before" "exit $rc: $(tail -2 "$out/by-hand-not-confirmed.txt" | tr '\n' '|')"
client_secret_file=""; client_id=""
byhand no-client "$fw" tamper --measurement "$tampered" --operator demo-operator --request-id no-client
client_id=publisher; client_secret_file=$work/client-secret
[ "$rc" = 2 ] && grep -q "^no  the publisher's client is not set" "$work/byhand.out" && [ -z "$(result)" ] && untouched
check $? "no client: without the publisher's client a tamper ends before the worker runs, and nothing is written" "exit $rc: $(grep -E '^no  |^by-hand' "$out/by-hand-no-client.txt" | tr '\n' '|' | cut -c1-400)"

step "The live writer holds the Lease, in zone B"
writer before
grep -q '"event":"lease"' "$out/writer-before.jsonl" && [ "$(lease_holder)" = train-writer-kind ]
check $? "writer: scripts/train-writer/writer.py took the Lease $lease in zone B (its own lease record, 120 s); it is the live holder the worker finds" \
  "holder $(lease_holder), log $(tr '\n' ' ' <"$out/writer-before.jsonl" | cut -c1-300)"

step "An interrupt before the write: by-hand.sh tamper, stopped while it waits out the live writer"
set_before=$(published); writes_before=$(writes)
byhand_interrupted interrupted-before-the-write '"step":"lease","status":"succeeded"' \
  tamper --measurement "$tampered" --operator demo-operator --request-id tamper-0 --yes
sleep 2
grep -q '"holder":"scenario-tamper:tamper-0"' "$work/byhand.out" && [ "$rc" != 0 ] && [ "$(published)" = "$set_before" ] && [ "$(writes)" = "$writes_before" ] \
  && [ -z "$(lease_holder)" ] && [ "$(locked)" = false ] && [ "$(forwards)" = 1 ]
check $? "interrupted before the write: a tamper stopped by an interrupt after it took the Lease from the live writer and before its write leaves the list as it was, with no write, the Lease without a holder, no lock on this machine and no forward" \
  "exit $rc, set $(published), writes $(( $(writes) - writes_before )), lease '$(lease_holder)', locked $(locked), forwards $(forwards)"
writer retaken   # the writer's next pass takes the free Lease, and is the live holder again

step "Tamper, by hand: by-hand.sh tamper"
set_before=$(published); writes_before=$(writes); t_tamper=$(now)
byhand tamper "$fw" tamper --measurement "$tampered" --operator demo-operator --subject sub-demo-operator --request-id tamper-1
tamper_job=$(job)
echo "$tamper_job" >"$out/job-tamper.json"
[ "$rc" = 0 ] && jq -e --arg v "$tampered" --arg b "$baseline_b" --argjson q "$quiet" '.result.ok and .result.data.readBack.values == [$v] and .result.data.baseline.values == [$b]
  and .result.data.lease.held and .result.data.lease.replaced == "train-writer-kind" and .result.data.lease.replacedWasLive and .result.data.lease.quietSeconds == $q
  and ([.events[].step] | index("lease") < index("publish")) and ([.events[] | select(.step == "cache-expiry" and .status == "succeeded")] | length == 1)' <<<"$tamper_job" >/dev/null
check $? "tamper: run from this machine, the worker held the baseline to the record and to the verifier's own record of a new channel, took the Lease from the live writer in zone B by compare-and-swap, waited $quiet s, replaced the whole set through the publisher over the forward, read the tampered value back alone, waited the cache window ($hook_ttl s here; 300 s on the zones) and read it again" \
  "exit $rc, $(jq -c '{result: .result | {ok, code, detail, lease: .data.lease}, steps: [.events[] | .step + ":" + .status]}' <<<"$tamper_job" 2>/dev/null | cut -c1-900)"
[ "$(published)" = "[\"$tampered\"]" ] && [ "$(( $(writes) - writes_before ))" = 1 ] && [ "$(lease_holder)" = scenario-tamper:tamper-1 ] && [ "$(locked)" = true ] && [ "$(forwards)" = 1 ]
check $? "tamper: the public trust list holds the tampered value alone for zone B's gateway, after exactly one write; the Lease in zone B names the scenario, the scenario lock is held on this machine and no forward of by-hand.sh is left" \
  "set $(published), writes $(( $(writes) - writes_before )), lease $(lease_holder), locked $(locked), forwards $(forwards)"
set_before=$(published); writes_before=$(writes); holder_before=$(lease_holder)
byhand second-tamper "$fw" tamper --measurement "$baseline_b" --operator demo-operator --request-id tamper-2
[ "$rc" = 2 ] && grep -q '^no  this machine already holds a tamper: restore it first' "$work/byhand.out" && [ -z "$(result)" ] \
  && [ "$(published)" = "$set_before" ] && [ "$(writes)" = "$writes_before" ] && [ "$(lease_holder)" = "$holder_before" ] && [ "$(locked)" = true ]
check $? "second tamper: a tamper before the restore ends before the worker runs, naming the tamper this machine holds; the tampered value, the Lease and the lock stay" \
  "exit $rc: $(grep -E '^no  |^by-hand' "$out/by-hand-second-tamper.txt" | tr '\n' '|' | cut -c1-500)"
writes_before=$(writes)
writer during; writer_rc=$?
[ "$writer_rc" = 0 ] && [ "$(jq -r 'select(.event == "not-leader") | .event' "$out/writer-during.jsonl" | head -1)" = not-leader ] \
  && grep -q 'scenario-tamper:tamper-1' "$out/writer-during.jsonl" && [ "$(writes)" = "$writes_before" ] && [ "$(lease_holder)" = scenario-tamper:tamper-1 ]
check $? "writer: during the scenario a pass of writer.py ends with not-leader, naming the scenario as the holder; it wrote nothing and the Lease is still the scenario's" \
  "exit $writer_rc, log $(tr '\n' ' ' <"$out/writer-during.jsonl" | cut -c1-300), lease $(lease_holder)"

step "The run: a new channel from zone A to zone B"
t=$(now); sleep 1; n=tampered-$(nonce)
result_call=$(call a "$n"); echo "zone a -> zone b, tampered value published: $result_call" | tee -a "$out/calls.txt"
sleep 3
ref=$(decisions a egress "$t" | jq -c 'select(.decision == "refused")' | tail -1)
est=$(decisions a egress "$t" | jq -c 'select(.decision == "established")' | tail -1)
echo "$ref" >"$out/refused-tampered.json"
[[ "$result_call" != 200\ * ]] && [ -z "$est" ] \
  && jq -e '.reason == "atls: peer rejected by verifier" and .code == "CHAN-MEASUREMENT-MISMATCH" and .peer == "spiffe://zone-b/gateway"' <<<"$ref" >/dev/null
check $? "refused: the next A -> B call got no answer, and zone A's egress recorded refused CHAN-MEASUREMENT-MISMATCH (atls: peer rejected by verifier) for spiffe://zone-b/gateway and no channel" \
  "result $result_call, refused $ref, established $est"
told=$(decisions b ingress "$t" | jq -c 'select(.decision == "refused")' | tail -1)
est=$(decisions b ingress "$t" | jq -c 'select(.decision == "established")' | tail -1)
echo "$told" >"$out/refused-tampered-b-ingress.json"
[ "$(echo_has "$n")" = 0 ] && [ -z "$est" ] && jq -e '.reason == "atls: peer not attested"' <<<"$told" >/dev/null
check $? "no application traffic: zone B's echo logged nothing of the call, and zone B's ingress recorded refused (atls: peer not attested) and no channel" \
  "echo lines $(echo_has "$n"), refused $told, established $est"

step "Restore, by hand, by another operator: by-hand.sh restore"
set_before=$(published); writes_before=$(writes)
byhand restore "$fw" restore --operator other-operator --subject sub-other-operator --request-id restore-1
restore_job=$(job)
echo "$restore_job" >"$out/job-restore.json"
[ "$rc" = 0 ] && jq -e --arg b "$baseline_b" '.result.ok and .result.data.restored and .result.data.readBack.values == [$b]
  and .result.data.probe.decision == "established" and .result.data.probe.train.expectedCount == 1
  and .result.data.restoredBy == "other-operator" and .result.data.takenOver == true' <<<"$restore_job" >/dev/null \
  && [ "$(jq -c '[.holder.preferredUsername, .restore.restoredBy, .restore.takenOver]' "$state/runs/tamper-1.json" 2>/dev/null)" = '["demo-operator","other-operator",true]' ]
check $? "restore: another operator's restore put the baseline back through the same publisher and read it back alone; after the cache window the worker's probe opened a channel through zone A's kubeconfig and zone A's egress recorded established under it; the run's record names both operators and says the lock was taken over" \
  "exit $rc, $(jq -c '{result: .result | {ok, code, detail, restoredBy: .data.restoredBy, takenOver: .data.takenOver, probe: .data.probe}, steps: [.events[] | .step + ":" + .status]}' <<<"$restore_job" 2>/dev/null | cut -c1-900)"
[ "$(published)" = "[\"$baseline_b\"]" ] && [ "$(( $(writes) - writes_before ))" = 1 ] && [ -z "$(lease_holder)" ] && [ "$(locked)" = false ] && [ "$(forwards)" = 1 ]
check $? "restore: the public list holds the baseline alone after exactly one write; the Lease in zone B has no holder, the scenario lock is free and no forward of by-hand.sh is left" \
  "set $(published), writes $(( $(writes) - writes_before )), lease '$(lease_holder)', locked $(locked), forwards $(forwards)"
t=$(now); sleep 1; n=restored-$(nonce)
result_call=$(call a "$n"); echo "zone a -> zone b, baseline restored: $result_call" | tee -a "$out/calls.txt"
sleep 3
est=$(decisions a egress "$t" | jq -c 'select(.decision == "established")' | tail -1)
echo "$est" >"$out/established-restored.json"
[[ "$result_call" == 200\ * ]] && [[ "$result_call" == *"$n"* ]] && [ "$(echo_has "$n")" -ge 1 ] && jq -e '.train.expectedCount == 1' <<<"$est" >/dev/null
check $? "channel working again: the next A -> B call was answered 200 by zone B's echo over a channel TRAIN accepted" "result $result_call, egress $est"

step "An interrupt after the write, and the restore that follows"
writes_before=$(writes)
byhand_interrupted interrupted-after-the-write '"step":"cache-expiry","status":"running"' \
  tamper --measurement "$tampered" --operator demo-operator --request-id tamper-3 --yes
sleep 2
[ "$rc" != 0 ] && [ "$(published)" = "[\"$tampered\"]" ] && [ "$(( $(writes) - writes_before ))" = 1 ] && [ "$(lease_holder)" = scenario-tamper:tamper-3 ] \
  && [ "$(held)" = tampered ] && [ "$(forwards)" = 1 ]
check $? "interrupted after the write: a tamper stopped by an interrupt inside the cache window leaves the tampered value published, the Lease naming the scenario and the tamper recorded on this machine, and no forward" \
  "exit $rc, set $(published), writes $(( $(writes) - writes_before )), lease '$(lease_holder)', held '$(held)', forwards $(forwards)"
writes_before=$(writes)
byhand restore-after-the-interrupt "$fw" restore --operator demo-operator --request-id restore-3
restore3_job=$(job)
[ "$rc" = 0 ] && jq -e --arg b "$baseline_b" '.result.ok and .result.data.restored and .result.data.readBack.values == [$b] and .result.data.probe.decision == "established"' <<<"$restore3_job" >/dev/null \
  && [ "$(published)" = "[\"$baseline_b\"]" ] && [ "$(( $(writes) - writes_before ))" = 1 ] && [ -z "$(lease_holder)" ] && [ "$(locked)" = false ] && [ "$(forwards)" = 1 ]
check $? "restore after the interrupt: the restore put the baseline back with one write and read it back alone, its probe opened a channel that zone A's egress recorded established, the Lease has no holder and the lock is free" \
  "exit $rc, $(jq -c '{result: .result | {ok, code, detail, probe: .data.probe.decision}}' <<<"$restore3_job" 2>/dev/null | cut -c1-500), set $(published), lease '$(lease_holder)', locked $(locked)"

writer after
grep -q '"event":"lease"' "$out/writer-after.jsonl" && [ "$(lease_holder)" = train-writer-kind ]
check $? "writer: after the restore the next pass of writer.py takes the Lease again" "holder $(lease_holder), log $(tr '\n' ' ' <"$out/writer-after.jsonl" | cut -c1-300)"

# --- records ----------------------------------------------------------------------------------------------
for z in a b; do for role in egress ingress; do decisions "$z" "$role" "$started" >"$out/decisions-$z-$role.jsonl"; done; done
k b -n ztd-data logs deploy/ztd-echo -c echo --since-time="$started" 2>/dev/null | grep -E 'accepted-|tampered-|restored-' >"$out/echo-b.log" || true
cp "$state/calls.jsonl" "$out/hook-calls.jsonl" 2>/dev/null || true
for run in tamper-1 tamper-3; do cp "$state/runs/$run.json" "$out/hook-run-$run.json" 2>/dev/null || true; done
tspa_log | jq -c 'select(.method != "GET") | {ts: (.ts // .time // null), method, path, status}' >"$out/tspa-writes.jsonl" 2>/dev/null || true
k b -n ztd-train-writer get lease "$lease" -o json | jq '{spec, resourceVersion: .metadata.resourceVersion}' >"$out/lease-after.json" 2>/dev/null || true
# Nothing of the run's secret may be in the record.
# The records name no path of the machine that ran the proof.
python3 - "$out" "$dir=<kept run>" "$work=<work>" "$root=<repository>" "$HOME=<home>" <<'PY'
import pathlib, sys
pairs = [a.split("=", 1) for a in sys.argv[2:]]
for f in pathlib.Path(sys.argv[1]).rglob("*"):
    if not f.is_file():
        continue
    try:
        text = f.read_text()
    except UnicodeDecodeError:
        continue
    new = text
    for old, to in pairs:
        new = new.replace(old, to)
    if new != text:
        f.write_text(new)
PY
leaked=0
if grep -rqF -- "$secret" "$out"; then leaked=1; fi
[ "$leaked" = 0 ]
check $? "the record does not hold the client's secret" "the secret was found under $out"
jq -n --arg started "$started" --arg ended "$(now)" --arg commit "$commit" --argjson dirty "$([ -z "$(git status --porcelain)" ] && echo false || echo true)" \
  --argjson ttl "$ttl" --argjson hook_ttl "$hook_ttl" --argjson quiet "$quiet" --arg fw "$fw" --arg t_tamper "$t_tamper" \
  --argjson run "$(jq '{kubernetes, kind_node_image, platform, images, commit}' "$dir/environment.json")" --argjson failures "$failures" '
  {proof: "train-tamper-by-hand", started: $started, ended: $ended, commit: $commit, dirty: $dirty,
   framework: $fw, gateway_cache_seconds: $ttl, hook_cache_wait_seconds: $hook_ttl, zones_cache_seconds: 300,
   lease_quiet_seconds: $quiet, tamper_called: $t_tamper, kept_run: $run, failures: $failures}' >"$out/environment.json"
echo
if [ "$failures" = 0 ]; then echo "verdict: all checks passed" | tee -a "$out/verdict.txt"
else echo "verdict: $failures check(s) failed" | tee -a "$out/verdict.txt"; fi
exit "$failures"
