#!/usr/bin/env bash
# The attested ingress configured from Kubernetes Ingress resources (deployment/helm/atls-gateway with
# ingress.routes.enabled; internal/connectorgateway/routes.go), on one kind cluster with Cilium and
# Istio in sidecar mode. The ingress is installed once from a values file that is never edited
# afterwards; every route change is a kubectl apply or delete of an Ingress. The peer connector (the
# egress role of cmd/connector-gateway, zone a's fixtures) and both zones' cmcd run on the host; the
# ingress pod reaches its zone's cmcd (zone b) over the host address the kind node sees.
#
#   none       no Ingress of the class: an attested peer's stream reaches no backend (no_route)
#   create     Ingress -> echo-a: the attested request reaches echo-a over the mesh
#   change     the same Ingress -> echo-b: echo-b alone receives the next request
#   delete     the Ingress deleted (an Ingress of another class left in place): nothing delivered
#   invalid    a Service off the lane, and a route with rules: rejected, nothing delivered
#   refusal    with a route in place (an attested call through it first), three peers are refused at
#              the handshake and the backend receives nothing from them: the expected identity with
#              evidence from an attester the zone does not trust (peer not attested), an attested peer
#              of the wrong identity, and a plain TLS client
#   mesh       echo-a and echo-b admit only the gateway's mesh identity (STRICT mTLS and an ALLOW
#              policy): another workload of the namespace is refused; the identities are recorded
#
#   scripts/verify-atls-gateway/routes.sh --out DIR
#       KEEP=1 keeps the cluster claude-zt34 and the registry. The cluster is reused when it exists.
# Needs docker, kind, kubectl, helm, jq, openssl, go, python3. Exit status: the number of failed checks.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
# shellcheck source=scripts/tools/pins.env disable=SC1091
. scripts/tools/pins.env

out=""
while [ $# -gt 0 ]; do
  case "$1" in
    --out) out=$2; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 125 ;;
  esac
done
[ -n "$out" ] || { echo "refused: --out DIR" >&2; exit 125; }
[ ! -e "$out" ] || [ -z "$(ls -A "$out")" ] || { echo "refused: $out is not empty" >&2; exit 125; }
mkdir -p "$out"
out="$(cd "$out" && pwd)"

cluster=claude-zt34 ctx=kind-claude-zt34 ns=ztd-data class=ztd-atls
reg=claude-zt34-registry
# The host as the kind node reaches it (default: the node's host.docker.internal), and the address zone
# b's cmcd listens on there. The defaults suit a Docker VM that forwards the host's loopback (Docker
# Desktop and the like); on a Linux bridge set ROUTES_HOST_ADDR to the kind network's gateway and
# ROUTES_CMCD_BIND to that address.
cmcd_bind=${ROUTES_CMCD_BIND:-127.0.0.1}
node_port=30443
free_port() { python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])'; }
# One run at a time on the named cluster: a second invocation is refused, never let to reset the first.
# The lock is in /tmp, whatever TMPDIR is, so every invocation on this machine sees the same one.
lock="/tmp/verify-atls-gateway-routes-$cluster.lock"
mkdir "$lock" 2>/dev/null || { echo "refused: another run holds $lock" >&2; exit 125; }
work="$(mktemp -d)"
# The run's own kubeconfig: the caller's current context is never changed.
export KUBECONFIG="$work/kubeconfig"
owned_cluster=false owned_registry=false
failures=0
pids=()
pass() { echo "PASS  $*" | tee -a "$out/verdict.txt"; }
fail() { echo "FAIL  $*" | tee -a "$out/verdict.txt"; failures=$((failures + 1)); }
step() { echo; echo "== $*"; }
k() { kubectl --context "$ctx" "$@"; }

cleanup() {
  k -n "$ns" logs deploy/ztd-atls-gateway-ingress -c atls-gateway --tail=-1 >"$out/gateway-ingress.jsonl" 2>/dev/null || true
  for p in "${pids[@]+"${pids[@]}"}"; do kill "$p" 2>/dev/null || true; done
  cp "$work"/*.log "$work"/*.jsonl "$out/" 2>/dev/null || true
  # Only what this run created is removed: a cluster or registry kept by an earlier run stays.
  if [ -z "${KEEP:-}" ]; then
    if $owned_cluster; then kind delete cluster --name "$cluster" >/dev/null 2>&1 || true; fi
    if $owned_registry; then docker rm -f "$reg" >/dev/null 2>&1 || true; fi
  fi
  rm -rf "$work"
  rmdir "$lock" 2>/dev/null || true
}
trap cleanup EXIT

started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
# The tested tree, taken before anything is built.
commit=$(git rev-parse HEAD)
dirty=$([ -z "$(git status --porcelain -- . ':!docs/evidences')" ] && echo false || echo true)

step "cluster: kind $cluster, Cilium, Istio (sidecar)"
if kind get clusters | grep -qx "$cluster"; then
  kind export kubeconfig --name "$cluster" >/dev/null 2>&1
  # A kept cluster: remove what an earlier run left (release, namespace, class), so every count
  # starts from zero.
  helm uninstall ztd-atls-gateway -n "$ns" >/dev/null 2>&1 || true
  k delete namespace "$ns" --ignore-not-found --wait=true --timeout=300s >/dev/null
  k delete ingressclass "$class" --ignore-not-found >/dev/null
else
  kind create cluster --name "$cluster" --image "$KIND_NODE_IMAGE" --config - <<KIND
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking: {disableDefaultCNI: true}
nodes:
  - role: control-plane
    extraPortMappings: [{containerPort: $node_port, hostPort: $(free_port), listenAddress: "127.0.0.1"}]
KIND
  owned_cluster=true   # only once created: a failed creation never deletes another run's cluster
fi
host_addr=${ROUTES_HOST_ADDR:-$(docker exec "$cluster-control-plane" getent hosts host.docker.internal | awk '{print $1; exit}')}
[ -n "$host_addr" ] || { echo "refused: no host address for the node; set ROUTES_HOST_ADDR" >&2; exit 125; }
# The host port the node port is published on (a free one at creation, read back for a kept cluster).
entry_port=$(docker port "$cluster-control-plane" "$node_port/tcp" | head -1 | sed 's/.*://')
platform=linux/$(docker exec "$cluster-control-plane" uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
# The node pulls nothing itself: every image is pulled on the host and loaded, so charts run by tag.
cilium_envoy=v1.37.6-1789133542-cbec91f666af0bf742da986d43832932dbb26b82
for image in quay.io/cilium/cilium:v1.20.2 quay.io/cilium/operator-generic:v1.20.2 "quay.io/cilium/cilium-envoy:$cilium_envoy" \
    docker.io/istio/pilot:1.31.5 docker.io/istio/proxyv2:1.31.5 python:3.12-slim; do
  # The node's platform only: with Docker's containerd image store an image is a multi-platform index
  # whose other platforms are not on the host, which `kind load` (all platforms) cannot import.
  docker image inspect "$image" >/dev/null 2>&1 || docker pull -q "$image" >/dev/null
  docker save --platform "$platform" "$image" |
    docker exec -i "$cluster-control-plane" ctr --namespace=k8s.io images import --platform "$platform" --digests --snapshotter=overlayfs - >/dev/null
done
helm repo add cilium https://helm.cilium.io/ >/dev/null 2>&1 || true
helm status cilium -n kube-system --kube-context "$ctx" >/dev/null 2>&1 ||
  helm upgrade --install cilium cilium/cilium --version 1.20.2 -n kube-system --kube-context "$ctx" \
    --set cni.exclusive=false --set ipam.mode=kubernetes --set operator.replicas=1 \
    --set image.useDigest=false --set operator.image.useDigest=false --set envoy.image.useDigest=false \
    --set image.pullPolicy=IfNotPresent --set operator.image.pullPolicy=IfNotPresent --set envoy.image.pullPolicy=IfNotPresent \
    --wait --timeout 10m >/dev/null
helm status istiod -n istio-system --kube-context "$ctx" >/dev/null 2>&1 || {
  helm upgrade --install istio-base oci://ghcr.io/istio/release/charts/base --version 1.31.5 -n istio-system --create-namespace --kube-context "$ctx" --wait >/dev/null
  helm upgrade --install istiod oci://ghcr.io/istio/release/charts/istiod --version 1.31.5 -n istio-system --kube-context "$ctx" --wait --timeout 10m >/dev/null
}

step "images: the gateway from the working tree, by digest through a local registry"
if ! docker inspect "$reg" >/dev/null 2>&1; then
  docker run -d --restart=always --name "$reg" --network kind -p "127.0.0.1:$(free_port):5000" registry:2 >/dev/null
  owned_registry=true
fi
host_reg=127.0.0.1:$(docker port "$reg" 5000/tcp | head -1 | sed 's/.*://')
docker exec "$cluster-control-plane" sh -c "mkdir -p /etc/containerd/certs.d/$reg:5000 && printf '[host.\"http://$reg:5000\"]\n  capabilities = [\"pull\", \"resolve\"]\n' >/etc/containerd/certs.d/$reg:5000/hosts.toml"
docker build -q -f deployment/docker/atls-gateway/Dockerfile -t "$host_reg/atls-gateway:routes" . >/dev/null
docker push -q "$host_reg/atls-gateway:routes" >/dev/null
digest=$(docker inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$host_reg/atls-gateway:routes" | grep "^$host_reg/atls-gateway@" | head -1 | cut -d@ -f2)

step "attesters and peer on the host: two cmcd (sw driver), the peer's egress role"
cmc_version=$(go list -m -f '{{.Version}}' github.com/Fraunhofer-AISEC/cmc)
GOBIN=$work/bin go install "github.com/Fraunhofer-AISEC/cmc/cmcd@$cmc_version"
go build -o "$work/bin/connector-gateway" ./cmd/connector-gateway
cmcd_a=127.0.0.1:$(free_port) cmcd_b_port=$(free_port) cmcd_x=127.0.0.1:$(free_port)
fx=$work/fixtures
ATLS_FIXTURE_DIR=$fx ATLS_FIXTURE_CMCD_A=$cmcd_a ATLS_FIXTURE_CMCD_B=$cmcd_bind:$cmcd_b_port \
  go test -count=1 -run '^TestWriteFixtures$' ./internal/atls/atlstest/ >"$work/fixtures.log" 2>&1
# A foreign attester: zone a of a second, unrelated fixture set, whose evidence no zone CA vouches for.
ATLS_FIXTURE_DIR=$work/foreign ATLS_FIXTURE_CMCD_A=$cmcd_x ATLS_FIXTURE_CMCD_B=127.0.0.1:$(free_port) \
  go test -count=1 -run '^TestWriteFixtures$' ./internal/atls/atlstest/ >>"$work/fixtures.log" 2>&1
# It trusts the genuine zones' CAs as well, so it accepts the ingress's evidence: a refusal is the ingress's.
jq --arg a "$fx/zone-a/ca.pem" --arg b "$fx/zone-b/ca.pem" '.rootCas += [$a, $b]' "$work/foreign/zone-a/cmcd.json" >"$work/foreign-cmcd.json"
mv "$work/foreign-cmcd.json" "$work/foreign/zone-a/cmcd.json"
for z in a b; do
  (cd "$work" && exec "$work/bin/cmcd" --config "$fx/zone-$z/cmcd.json") >"$work/cmcd-$z.log" 2>&1 &
  pids+=($!)
done
(cd "$work" && exec "$work/bin/cmcd" --config "$work/foreign/zone-a/cmcd.json") >"$work/cmcd-foreign.log" 2>&1 &
pids+=($!)
cat "$fx/zone-a/ca.pem" "$fx/zone-b/ca.pem" >"$work/trust.pem"
peer() { # NAME ZONE PEER-ID CMCD: an egress role on the host towards the ingress's node port
  local port; port=$(free_port); peer_addr=$port
  jq -n --arg l "127.0.0.1:$port" --arg t "127.0.0.1:$entry_port" --arg c "$fx/zone-$2/cert.pem" --arg k "$fx/zone-$2/key.pem" \
    --arg ca "$work/trust.pem" --arg cmcd "$4" --arg id "$3" \
    '{role: "egress", listen: $l, target: $t, certificate: $c, key: $k, ca: $ca, cmcd: $cmcd, peerIdentity: $id}' >"$work/peer-$1.json"
  "$work/bin/connector-gateway" --config "$work/peer-$1.json" >"$work/peer-$1.jsonl" 2>"$work/peer-$1.log" &
  pids+=($!)
}
sleep 3
peer zone-a a spiffe://b/gateway "$cmcd_a"; peer_port=$peer_addr
# The wrong peer: zone b's own credentials and attester, so its evidence verifies, but its identity is
# not the one the ingress expects (spiffe://a/gateway).
peer zone-b b spiffe://b/gateway "$cmcd_bind:$cmcd_b_port"; wrong_port=$peer_addr
# The unattested peer: zone a's certificate (the expected identity), evidence from the foreign attester.
peer foreign a spiffe://b/gateway "$cmcd_x"; foreign_port=$peer_addr

step "install: namespace, member services (echo-a, echo-b on the lane; echo-c off it), the gateway"
k create namespace "$ns" --dry-run=client -o yaml | k apply -f - >/dev/null
k label namespace "$ns" istio-injection=enabled --overwrite >/dev/null
k -n "$ns" create secret tls atls-gateway-tls --cert "$fx/zone-b/cert.pem" --key "$fx/zone-b/key.pem" --dry-run=client -o yaml | k apply -f - >/dev/null
echo_app() { # NAME LANE(true|false)
  local lane_label="" lane_sel=""
  if [ "$2" = true ]; then lane_label="ztd.facis.io/attested-route: $class"; lane_sel="ztd.facis.io/attested-route: $class"; fi
  cat <<YAML
apiVersion: v1
kind: ServiceAccount
metadata: {name: $1, namespace: $ns}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: $1, namespace: $ns}
spec:
  replicas: 1
  selector: {matchLabels: {app.kubernetes.io/name: $1}}
  template:
    metadata:
      labels: {app.kubernetes.io/name: $1, ${lane_label:-dummy: x}}
      annotations: {sidecar.istio.io/nativeSidecar: "true"}
    spec:
      serviceAccountName: $1
      containers:
        - name: echo
          image: python:3.12-slim
          imagePullPolicy: IfNotPresent
          env: [{name: NAME, value: $1}]
          command: [python3, -u, -c, "import socket,os\ns=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('0.0.0.0',8080));s.listen(16)\nwhile True:\n  c,a=s.accept();c.settimeout(10)\n  try:\n    l=c.makefile().readline()\n  except Exception:\n    l=''\n  if l:\n    print('req',a,flush=True);c.sendall((os.environ['NAME']+'\\\\n').encode())\n  c.close()"]
          ports: [{name: tcp-echo, containerPort: 8080}]
---
apiVersion: v1
kind: Service
metadata: {name: $1, namespace: $ns}
spec:
  selector: {app.kubernetes.io/name: $1, ${lane_sel:-dummy: x}}
  ports: [{name: tcp-echo, port: 8080, targetPort: 8080}]
YAML
}
{ echo_app echo-a true; echo "---"; echo_app echo-b true; echo "---"; echo_app echo-c false; } >"$work/members.yaml"
cat >>"$work/members.yaml" <<YAML
---
# The member services' mesh rule: mutual TLS only, and on the lane's port only the gateway's identity.
apiVersion: security.istio.io/v1
kind: PeerAuthentication
metadata: {name: default, namespace: $ns}
spec: {mtls: {mode: STRICT}}
---
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata: {name: members-from-gateway, namespace: $ns}
spec:
  selector: {matchLabels: {ztd.facis.io/attested-route: $class}}
  action: ALLOW
  rules:
    - from: [{source: {principals: ["cluster.local/ns/$ns/sa/atls-gateway"]}}]
      to: [{operation: {ports: ["8080"]}}]
---
# kind scaffold, standing in for the umbrella's lanes of the gateway pods (DNS, istiod, the zone's
# cmcd): not part of the chart under test.
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: kind-scaffold-gateway, namespace: $ns}
spec:
  endpointSelector: {matchLabels: {app.kubernetes.io/name: atls-gateway}}
  egress:
    - toEndpoints: [{matchLabels: {k8s:io.kubernetes.pod.namespace: kube-system, k8s-app: kube-dns}}]
      toPorts: [{ports: [{port: "53", protocol: ANY}]}]
    - toEndpoints: [{matchLabels: {k8s:io.kubernetes.pod.namespace: istio-system, app: istiod}}]
      toPorts: [{ports: [{port: "15012", protocol: TCP}]}]
    - toCIDR: ["$host_addr/32"]
      toPorts: [{ports: [{port: "$cmcd_b_port", protocol: TCP}]}]
YAML
k apply -f "$work/members.yaml" >/dev/null
k -n "$ns" rollout status deploy/echo-a deploy/echo-b deploy/echo-c --timeout=300s >/dev/null
src=$(docker network inspect kind -f '{{range .IPAM.Config}}{{if .Gateway}}{{.Gateway}} {{end}}{{end}}' | tr ' ' '\n' | grep -E '^[0-9.]+$' | head -1)
cat >"$out/values-routes.yaml" <<YAML
# The one values file of this run: installed once, never edited; routes come from Ingress resources.
name: ztd-atls-gateway
image: {repository: $reg:5000/atls-gateway, digest: "$digest"}
tlsSecret: atls-gateway-tls
cmcd: {address: "$host_addr:$cmcd_b_port"}
attestation: {enabled: false}
ingress:
  enabled: true
  port: 8443
  peerIdentity: spiffe://a/gateway
  upstream: {name: ""}
  routes: {enabled: true, ingressClass: $class, ports: [8080], intervalSeconds: 2}
  service: {type: NodePort, port: 443, nodePort: $node_port, externalTrafficPolicy: Local}
  sourceRanges: ["$src/32"]
egress: {enabled: false}
YAML
helm upgrade --install ztd-atls-gateway deployment/helm/atls-gateway -n "$ns" --kube-context "$ctx" \
  -f "$out/values-routes.yaml" --set-file trustCaCert="$work/trust.pem" --wait --timeout 300s >"$work/helm.log"
values_sha=$(shasum -a 256 "$out/values-routes.yaml" | cut -d' ' -f1)

events() { k -n "$ns" logs deploy/ztd-atls-gateway-ingress -c atls-gateway --tail=-1 2>/dev/null | grep '^{' || true; }
mark=0
since() { mark=$(events | wc -l | tr -d ' '); } # later waits match only decisions recorded after this
wait_route() { # DECISION TARGET-OR-EMPTY [NAME GENERATION]: until the gateway records the route decision
  for _ in $(seq 1 60); do
    if events | tail -n +$((mark + 1)) | jq -e --arg d "$1" --arg t "$2" --arg n "${3:-}" --arg g "${4:-}" \
        'select(.decision == $d and ((.route.target // "") == $t) and ($n == "" or .route.name == $n) and ($g == "" or (.route.generation|tostring) == $g))' >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  return 1
}
count() { k -n "$ns" logs "deploy/$1" -c echo --tail=-1 2>/dev/null | grep -c '^req' || true; }
counters() { printf '%s\t%s\t%s\t%s\n' "$1" "$(count echo-a)" "$(count echo-b)" "$(count echo-c)" >>"$out/backend-counters.tsv"; }
call() { # PORT: one stream through the peer's egress; prints the first line the backend sent
  python3 - "$1" <<'PY'
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=15)
s.settimeout(15)
try:
    s.sendall(b"hello\n")
    print(s.makefile().readline().strip())
except Exception:
    print("")
PY
}
lifecycle() { echo "# $1"; cat; echo "---"; } # appends a step's manifest to route-lifecycle.yaml
ingress_yaml() { # NAME CLASS SERVICE
  cat <<YAML
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: {name: $1, namespace: $ns}
spec:
  ingressClassName: $2
  defaultBackend: {service: {name: $3, port: {number: 8080}}}
YAML
}
apply() { # STEP-LABEL: the manifest on stdin, applied and kept
  local m; m=$(cat)
  since
  printf '%s\n' "$m" | lifecycle "$1" >>"$out/route-lifecycle.yaml"
  printf '%s\n' "$m" | k apply -f - >/dev/null
}
gen() { k -n "$ns" get ingress "$1" -o jsonpath='{.metadata.generation}'; }
printf 'step\techo-a\techo-b\techo-c\n' >"$out/backend-counters.tsv"
: >"$out/route-lifecycle.yaml"
echo '[]' >"$out/observed-generations.json"
observe() { # STEP NAME: the Ingress's generation and the gateway's recorded decision for it
  local g="" d
  g=$(gen "$2" 2>/dev/null || true)
  # A deleted Ingress's last decision is the removal, which names no Ingress.
  if [ -n "$g" ]; then d=$(events | jq -c --arg n "$2" 'select(.route != null and (.route.name // "") == $n)' | tail -1)
  else d=$(events | jq -c 'select(.decision == "route_removed")' | tail -1); fi
  jq --arg s "$1" --arg n "$2" --arg g "$g" --argjson d "${d:-null}" '. + [{step: $s, ingress: $n, generation: ($g|tonumber? // null), gatewayDecision: $d}]' \
    "$out/observed-generations.json" >"$work/og.json" && mv "$work/og.json" "$out/observed-generations.json"
}

step "none: no Ingress of the class"
counters start
if wait_route route_removed "" && [ -z "$(call "$peer_port")" ] && [ "$(count echo-a)$(count echo-b)$(count echo-c)" = 000 ] \
    && events | jq -e 'select(.decision == "refused" and .reason == "no_route" and .peer == "spiffe://a/gateway")' >/dev/null; then
  pass "none: the attested peer's stream was refused (no_route) and reached no backend"
else fail "none: a stream was delivered without a route"; fi
counters none

step "create: Ingress route -> echo-a"
apply create < <(ingress_yaml route "$class" echo-a)
if wait_route route_applied echo-a.$ns.svc.cluster.local.:8080 route 1 && [ "$(call "$peer_port")" = echo-a ] && [ "$(count echo-a)" = 1 ] && [ "$(count echo-b)" = 0 ]; then
  pass "create: Ingress route (generation $(gen route)) applied; the attested request reached echo-a"
else fail "create: the attested request did not reach echo-a alone"; fi
observe create route; counters create

step "change: the same Ingress -> echo-b (no Helm change)"
apply change < <(ingress_yaml route "$class" echo-b)
if wait_route route_applied echo-b.$ns.svc.cluster.local.:8080 route 2 && [ "$(call "$peer_port")" = echo-b ] && [ "$(count echo-a)" = 1 ] && [ "$(count echo-b)" = 1 ]; then
  pass "change: generation $(gen route) applied; echo-b alone received the next request"
else fail "change: the retarget did not take effect, or echo-a still received"; fi
observe change route; counters change

step "delete: the Ingress deleted, an Ingress of another class in place"
apply wrong-class < <(ingress_yaml other nginx echo-a)
echo "# delete: kubectl delete ingress route" >>"$out/route-lifecycle.yaml"; echo "---" >>"$out/route-lifecycle.yaml"
since
k -n "$ns" delete ingress route >/dev/null
if wait_route route_removed "" && [ -z "$(call "$peer_port")" ] && [ "$(count echo-a)" = 1 ] && [ "$(count echo-b)" = 1 ]; then
  pass "delete: nothing delivered after the deletion; the Ingress of class nginx enabled nothing"
else fail "delete: a stream was delivered after the deletion"; fi
observe delete route; counters delete

step "invalid: a Service off the lane; a route with rules"
apply invalid-destination < <(ingress_yaml bad "$class" echo-c)
ok=true
wait_route route_rejected "" bad 1 && events | jq -e 'select(.decision == "route_rejected" and .reason == "invalid_destination" and .route.name == "bad")' >/dev/null || ok=false
[ -z "$(call "$peer_port")" ] || ok=false
observe invalid-destination bad
apply unsupported-shape <<YAML
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: {name: bad, namespace: $ns}
spec:
  ingressClassName: $class
  rules: [{host: member.example, http: {paths: [{path: /, pathType: Prefix, backend: {service: {name: echo-a, port: {number: 8080}}}}]}}]
YAML
wait_route route_rejected "" bad 2 && events | jq -e 'select(.decision == "route_rejected" and .reason == "unsupported_route" and .route.generation == 2)' >/dev/null || ok=false
[ -z "$(call "$peer_port")" ] || ok=false
observe unsupported-shape bad
[ "$(count echo-a)$(count echo-b)$(count echo-c)" = 110 ] || ok=false
if $ok; then pass "invalid: echo-c (off the lane) rejected as invalid_destination, a route with rules as unsupported_route; nothing delivered"
else fail "invalid: a rejected route enabled traffic"; fi
counters invalid
k -n "$ns" delete ingress bad other >/dev/null

step "refusal: with a route to echo-a, peers that cannot be attested"
apply refusal-route < <(ingress_yaml route "$class" echo-a)
ok=true
wait_route route_applied echo-a.$ns.svc.cluster.local.:8080 route || ok=false
[ "$(call "$peer_port")" = echo-a ] || ok=false   # the route carries an attested call first
before=$(count echo-a)
since
verified_before=$(grep -c 'SUCCESS: Verification' "$work/cmcd-foreign.log" || true)
foreign=$(call "$foreign_port")
sleep 1
# The foreign peer's attester verified the ingress's evidence during this attempt: the refusal is the
# ingress's, not the caller's.
[ "$(grep -c 'SUCCESS: Verification' "$work/cmcd-foreign.log" || true)" -gt "$verified_before" ] || ok=false
wrong=$(call "$wrong_port")
timeout 15 openssl s_client -connect "127.0.0.1:$entry_port" -tls1_3 -servername x </dev/null >"$work/plain-tls.log" 2>&1 || true
sleep 3
fresh=$(events | tail -n +$((mark + 1)))
printf '%s\n' "$fresh" >"$out/refusal-decisions.jsonl"
[ -z "$foreign$wrong" ] && [ "$(count echo-a)" = "$before" ] || ok=false
jq -e -s '[.[] | select(.decision == "refused" and .reason == "atls: peer not attested")] | length >= 1' <<<"$fresh" >/dev/null || ok=false
jq -e -s '[.[] | select(.decision == "refused" and .reason == "atls: peer certificate identity rejected")] | length >= 2' <<<"$fresh" >/dev/null || ok=false
jq -e -s '[.[] | select(.decision == "established")] | length == 0' <<<"$fresh" >/dev/null || ok=false
# The foreign peer's own record: its side accepted the ingress (it trusts the zones) and never established.
! grep -q '"established"' "$work/peer-foreign.jsonl" || ok=false
if $ok; then
  pass "refusal: after an attested call through the route, the expected identity with untrusted evidence (peer not attested at the ingress, while its own attester verified the ingress), a peer of the wrong identity and a plain TLS client were refused at the handshake; echo-a received nothing from them"
else fail "refusal: an unattested or wrong peer reached the backend, or the refusals were not recorded"; fi
if [ "$(call "$peer_port")" = echo-a ]; then pass "control: the attested peer still reaches echo-a"; else fail "control: the attested peer did not reach echo-a"; fi
observe refusal route; counters refusal

step "mesh: the members admit only the gateway's identity"
denied() { k -n "$ns" exec deploy/echo-a -c istio-proxy -- pilot-agent request GET stats 2>/dev/null | awk -F': ' '/^tcp\.rbac\.denied/ {print $2}'; }
denied_before=$(denied)
k -n "$ns" run other --image=python:3.12-slim --image-pull-policy=IfNotPresent --restart=Never \
  --annotations=sidecar.istio.io/nativeSidecar=true --command -- python3 -c \
  "import socket,time
time.sleep(5)
try:
  s=socket.create_connection(('echo-a',8080),timeout=10);s.settimeout(10);s.sendall(b'hello\\n');print('got',repr(s.recv(64)))
except Exception as e: print('refused',e)" >/dev/null
other_ok=true
k -n "$ns" wait --for=jsonpath='{.status.phase}'=Succeeded pod/other --timeout=180s >/dev/null || other_ok=false
other=$(k -n "$ns" logs pod/other -c other 2>/dev/null || true)
denied_after=$(denied)
echo "$other" >"$work/other-caller.log"
gw_pod=$(k -n "$ns" get pod -l app.kubernetes.io/component=ingress -o jsonpath='{.items[0].metadata.name}')
spiffe() { k -n "$ns" exec "$1" -c istio-proxy -- pilot-agent request GET certs 2>/dev/null \
  | jq -r '[.certificates[].cert_chain[]?.subject_alt_names[]?.uri] | map(select(. != null)) | first // ""'; }
rbac() { k -n "$ns" exec "deploy/$1" -c istio-proxy -- pilot-agent request GET stats 2>/dev/null | grep -E 'rbac\.(allowed|denied)' | tr '\n' ';' ; }
jq -n --arg gw "$(spiffe "$gw_pod")" --arg a "$(spiffe "$(k -n "$ns" get pod -l app.kubernetes.io/name=echo-a -o jsonpath='{.items[0].metadata.name}')")" \
  --arg b "$(spiffe "$(k -n "$ns" get pod -l app.kubernetes.io/name=echo-b -o jsonpath='{.items[0].metadata.name}')")" \
  --arg ra "$(rbac echo-a)" --arg rb "$(rbac echo-b)" --arg other "$other" \
  '{gateway: $gw, "echo-a": $a, "echo-b": $b, peerAuthentication: "STRICT", allowedPrincipal: "cluster.local/ns/ztd-data/sa/atls-gateway",
    rbacStats: {"echo-a": $ra, "echo-b": $rb}, otherCaller: $other, otherDenied: {before: $db, after: $da}}' --arg db "${denied_before:-}" --arg da "${denied_after:-}" >"$out/mesh-identities.json"
if $other_ok && jq -e '(.gateway | endswith("/ns/ztd-data/sa/atls-gateway")) and (."echo-a" | endswith("/sa/echo-a")) and (."echo-b" | endswith("/sa/echo-b"))
    and (.otherCaller | test("^(got b..|refused)")) and (.otherCaller | test("echo-a") | not)
    and ((.otherDenied.after | tonumber) > (.otherDenied.before | tonumber))' "$out/mesh-identities.json" >/dev/null; then
  pass "mesh: the gateway's mesh identity $(jq -r .gateway "$out/mesh-identities.json") is the one echo-a and echo-b admit; another workload was refused"
else fail "mesh: identities not as expected, or another workload reached echo-a"; fi
counters final

jq -n --arg started "$started" --arg finished "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --arg commit "$commit" \
  --arg dirty "$dirty" \
  --arg digest "$digest" --arg values "$values_sha" --arg k8s "$(k version -o json | jq -r .serverVersion.gitVersion)" \
  --arg node "$KIND_NODE_IMAGE" --arg cmc "$cmc_version" --arg go "$(go env GOVERSION)" --argjson failures "$failures" \
  '{started: $started, finished: $finished, commit: $commit, dirty: ($dirty == "true"), gatewayImageDigest: $digest, valuesSha256: $values,
    kubernetes: $k8s, kindNodeImage: $node, cilium: "1.20.2", istio: "1.31.5 (sidecar)", cmc: $cmc, go: $go, failures: $failures}' >"$out/environment.json"
echo; cat "$out/verdict.txt"
exit "$failures"
