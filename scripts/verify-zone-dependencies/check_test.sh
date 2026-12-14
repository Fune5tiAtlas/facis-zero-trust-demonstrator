#!/usr/bin/env bash
# shellcheck disable=SC2016,SC2329 # bash -c bodies take their values as arguments; helpers run through expect
# The cases of scripts/verify-zone-dependencies/check.sh against stand-ins: a kubectl that answers
# from fixture files and serves each readiness body on a loopback port (HTTP or HTTPS) for its
# port-forward, and a helm that lists fixture releases. The manifests are signed with a throwaway key
# by the real cosign, as the release workflow signs them (no transparency log). A PASS the zone has
# not earned is the failure this file looks for: an image pinned for another release or namespace
# taken as known, a container running another image than its release declares, a pod that runs nothing
# taken as ready, a probe read on the wrong path or cut short, a workload or namespace of the project
# left unjudged, a run that stopped half-way leaving records.
#
#   scripts/verify-zone-dependencies/check_test.sh
#
# Needs bash, jq, curl, cosign, openssl, git and python3 with PyYAML. No cluster, and no network
# beyond 127.0.0.1. The charts' pins are read from the repository's deployment/helm.
# Exit status: the number of failed cases; 64 when a tool is missing.
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
check=$here/check.sh
for tool in jq curl cosign openssl git python3; do command -v "$tool" >/dev/null || { echo "check_test: missing tool: $tool" >&2; exit 64; }; done
python3 -c 'import yaml' 2>/dev/null || { echo "check_test: missing tool: PyYAML for python3" >&2; exit 64; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failures=0 cases=0
ok() { cases=$((cases + 1)); echo "ok    $1"; }
bad() { cases=$((cases + 1)); failures=$((failures + 1)); echo "FAIL  $1"; }
expect() { # what command...: one case
  local what=$1; shift
  if "$@"; then ok "$what"; else bad "$what"; fi
}
has() { grep -qF -- "$2" "$1"; }
lacks() { ! grep -qF -- "$2" "$1"; }
quiet() { "$@" >/dev/null; }
digest() { printf 'sha256:%s' "$(printf '%064d' 0 | tr 0 "$1")"; }
repo=ghcr.io/example/facis-zero-trust-demonstrator
# The TSA chart's mirrors (nats, tsa-policy) and the digests it pins, read as check.sh reads them.
chart_pin() { python3 "$here/yaml-images.py" pins "$here/../../deployment/helm/$1/values.yaml" | jq -r --arg n "$2" 'select(.name == $n) | .digest'; }
NATS=$(chart_pin tsa-policy nats) TSAP=$(chart_pin tsa-policy tsa-policy)
[[ "$NATS" == sha256:* ]] && [[ "$TSAP" == sha256:* ]] || { echo "check_test: the tsa-policy chart pins no nats and tsa digest" >&2; exit 64; }

# ---- the stand-ins ----------------------------------------------------------------------------
mkdir -p "$work/bin"
cat >"$work/serve.py" <<'EOF'
"""Serve one readiness body for a port-forward: {"code", "path", "scheme", "body"} from a file, and
optionally "truncate" (a Content-Length longer than the body, then the connection closed) or
"sleep" (seconds between the status line and the body). Any other path answers 404; a method
other than GET answers 501. Prints the line kubectl port-forward prints, then serves until killed."""
import http.server, json, os, ssl, sys, time

spec = json.load(open(sys.argv[1]))
seen = sys.argv[1] + ".seen"

class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        # The path as sent: http.server folds a leading // in self.path.
        path = self.requestline.split(" ")[1]
        with open(seen, "a") as f:
            f.write(path + "\n")
        code = spec["code"] if path == spec["path"] else 404
        body = spec["body"].encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(body) + (100 if spec.get("truncate") else 0)))
        self.end_headers()
        self.wfile.flush()
        time.sleep(spec.get("sleep", 0))
        self.wfile.write(body)
    def log_message(self, *a):
        pass

srv = http.server.HTTPServer(("127.0.0.1", 0), H)
if spec.get("scheme", "http") == "https":
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(os.environ["FAKE_CERT"], os.environ["FAKE_KEY"])
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
print("Forwarding from 127.0.0.1:%d -> %s" % (srv.server_address[1], sys.argv[2]), flush=True)
srv.serve_forever()
EOF
cat >"$work/bin/kubectl" <<'EOF'
#!/usr/bin/env bash
[ "$1" = --context ] && shift 2
case "$*" in
  "get namespace kube-system -o jsonpath={.metadata.uid}") cat "$FAKE/uid"; exit ;;
  "get namespaces -o json") cat "$FAKE/namespaces.json"; exit ;;
  "get pods -A -o json")
    [ ! -f "$FAKE/pods.down" ] || { echo "error: the server is down" >&2; exit 1; }
    # Someone replaces the manifest once it has been verified.
    [ -z "${FAKE_SWAP_FROM:-}" ] || cp "$FAKE_SWAP_FROM" "$FAKE_SWAP_TO"
    cat "$FAKE/pods.json"; exit ;;
  "get deployments,statefulsets,daemonsets -A -o json") cat "$FAKE/workloads.json"; exit ;;
  "version --client -o json") echo '{"clientVersion":{"gitVersion":"v0.0.0-stand-in"}}'; exit ;;
esac
if [ "$1" = -n ] && [ "$3" = port-forward ]; then
  body="$FAKE/bodies/$2.${4#pod/}.${5#:}"
  [ -f "$body" ] || { echo "error: unable to forward port ${5#:}: nothing listens" >&2; exit 1; }
  exec python3 "$FAKE_SERVE" "$body" "${5#:}"
fi
echo "kubectl stand-in: unexpected $*" >&2; exit 99
EOF
cat >"$work/bin/helm" <<'EOF'
#!/usr/bin/env bash
case "$*" in
  "version --short") echo "${FAKE_HELM_VERSION:-v4.0.0-stand-in}" ;;
  *" get manifest "*)
    [ ! -f "$FAKE/manifest.down" ] || { echo "Error: the release storage is down" >&2; exit 1; }
    set -- $*; shift 4 # --kube-context X get manifest RELEASE -n NAMESPACE
    f="$FAKE/manifests/$3.$1.yaml"; [ ! -f "$f" ] || cat "$f" ;;
  # As Helm does: no flag lists a release in status unknown.
  *" list "*) echo "$*" >"$FAKE/helm.args"; jq '[.[] | select(.status != "unknown")]' "$FAKE/helm.json" ;;
  *) echo "helm stand-in: unexpected $*" >&2; exit 99 ;;
esac
EOF
chmod +x "$work/bin/kubectl" "$work/bin/helm"
openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=localhost -days 1 \
  -keyout "$work/tls.key" -out "$work/tls.crt" >/dev/null 2>&1 || { echo "check_test: openssl could not make a certificate" >&2; exit 64; }
(cd "$work" && COSIGN_PASSWORD="" cosign generate-key-pair >/dev/null 2>&1) || { echo "check_test: cosign could not make a key pair" >&2; exit 64; }

# ---- the releases -------------------------------------------------------------------------------
# rc.5, the reference: connector D1, participant D2, token-store D3, tsa-git G, tcr T. rc.2, the
# known release: connector K1, participant K2, token-store K3. P and Q: third-party digests.
D1=$(digest 1) D2=$(digest 2) D3=$(digest 3) G=$(digest 4) T=$(digest 5) K1=$(digest a) K2=$(digest b) K3=$(digest c) KX=$(digest d)
P=$(digest e) Q=$(digest f) X=$(digest 9)
manifest() { # dir tag images-json [publicKey]
  mkdir -p "$1"
  jq -n --arg tag "$2" --argjson images "$3" --arg key "${4:-}" \
    '{tag: $tag, version: ($tag | ltrimstr("v")), images: $images,
      charts: [{name: "connector", version: "0.1.0-rc.5"}, {name: "token-store", version: "0.1.0-rc.5"}]}
     + (if $key == "" then {} else {publicKey: $key} end)' >"$1/release-manifest.json"
  (cd "$work" && COSIGN_PASSWORD="" cosign sign-blob --yes --key cosign.key --tlog-upload=false --new-bundle-format=false \
    --output-signature "$1/release-manifest.json.sig" "$1/release-manifest.json" >/dev/null 2>&1)
}
manifest "$work/rc5" v9.9.9-rc.5 "[{\"name\":\"connector\",\"digest\":\"$D1\"},{\"name\":\"participant\",\"digest\":\"$D2\"},{\"name\":\"token-store\",\"digest\":\"$D3\"},{\"name\":\"tsa-git\",\"digest\":\"$G\"},{\"name\":\"tcr\",\"digest\":\"$T\"}]"
manifest "$work/rc2" v9.9.9-rc.2 "[{\"name\":\"connector\",\"digest\":\"$K1\"},{\"name\":\"participant\",\"digest\":\"$K2\"},{\"name\":\"token-store\",\"digest\":\"$K3\"}]"
mkdir -p "$work/known/sub"
cat >"$work/known/ztd-connector.yaml" <<EOF
image: {repository: $repo/connector, digest: "$K1"}
# image: {repository: $repo/token-store, digest: "$K3"}
EOF
cat >"$work/known/ztd-resource.yaml" <<EOF
image: {repository: $repo/protected-resource, digest: "$KX"}
EOF
cat >"$work/known/sub/ztd-participant.yaml" <<EOF
image: {repository: $repo/participant, digest: "$K2"}
EOF
# A release of the known release's images that is not one of --known-releases.
cat >"$work/known/verification-postgres.yaml" <<EOF
image: {repository: $repo/token-store, digest: "$K3"}
EOF
echo "pins nothing" >"$work/known/README.md"

# ---- the zones ----------------------------------------------------------------------------------
# [NS=namespace] [OWNER=Kind/name [HASH=pod-template-hash]] pod NAME RELEASE PHASE IMAGE IMAGE_ID PROBE
# [INIT_CONTAINERS] [PORTS] [READY]: one pod, in namespace ztd unless NS says, with no instance label
# when RELEASE is empty, controlled by OWNER when set; the container is ready by the kubelet when it runs an image in a
# running pod, unless READY says. An init container's status takes its image (or its "x-id") as its
# imageID and, with restartPolicy Always, is ready in a running pod unless its "x-ready" says.
pod() {
  jq -n --arg ns "${NS:-ztd}" --arg n "$1" --arg r "$2" --arg phase "$3" --arg image "$4" --arg id "$5" --argjson probe "$6" \
    --argjson init "${7:-[]}" --argjson ports "${8:-[]}" --arg ready "${9:-}" --arg owner "${OWNER:-}" --arg hash "${HASH:-}" '
    {metadata: ({namespace: $ns, name: $n,
                 labels: ((if $r == "" then {} else {"app.kubernetes.io/instance": $r} end) + (if $hash == "" then {} else {"pod-template-hash": $hash} end))}
                + (if $owner == "" then {} else {ownerReferences: [{kind: ($owner | split("/")[0]), name: ($owner | split("/")[1]), controller: true}]} end)),
     spec: {initContainers: $init,
            containers: [{name: "app", image: $image, ports: $ports} + (if $probe == null then {} else {readinessProbe: {httpGet: $probe}} end)]},
     status: ({phase: $phase,
              initContainerStatuses: [$init[] | {name, imageID: (.["x-id"] // .image),
                ready: (if has("x-ready") then .["x-ready"] else (.restartPolicy == "Always" and $phase == "Running") end)}],
              containerStatuses: [{name: "app", imageID: $id,
                                   ready: (if $ready == "" then ($phase == "Running" and $id != "") else $ready == "true" end)}]})}'
}
proxy="docker.io/istio/proxyv2:1.0.0@$P"
# A native sidecar (an init container that keeps running) holding the application's probes.
sidecar() { # application probe path port
  jq -nc --arg p "$1" --argjson port "$2" --arg image "$proxy" '[{name: "istio-proxy", image: $image, restartPolicy: "Always",
    env: [{name: "ISTIO_KUBE_APP_PROBERS", value: ({"/app-health/app/readyz": {httpGet: {path: $p, port: $port, scheme: "HTTP"}, timeoutSeconds: 1}} | tojson)}]}]'
}
# The same sidecar over a TCP probe, as Istio stores it.
tcp_sidecar() { # port
  jq -nc --argjson port "$1" --arg image "$proxy" '[{name: "istio-proxy", image: $image, restartPolicy: "Always",
    env: [{name: "ISTIO_KUBE_APP_PROBERS", value: ({"/app-health/app/readyz": {tcpSocket: {port: $port}, timeoutSeconds: 1}} | tojson)}]}]'
}
rewritten='{"path":"/app-health/app/readyz","port":15020,"scheme":"HTTP"}'
body() { # zone pod port code path scheme body [extra-json]
  mkdir -p "$1/bodies"
  jq -n --argjson code "$4" --arg path "$5" --arg scheme "$6" --arg body "$7" --argjson extra "${8:-{\}}" \
    '{code: $code, path: $path, scheme: $scheme, body: $body} + $extra' >"$1/bodies/ztd.$2.$3"
}
zone() { # dir: an empty zone, UID uid-1, with the namespaces ztd (data plane), ztd-mgmt (management
  # plane), ztd-train (the project's, no label) and theirs (another project's)
  mkdir -p "$1"
  printf uid-1 >"$1/uid"
  jq -n '{items: [{metadata: {name: "ztd", labels: {"ztd.facis.io/plane": "data"}}},
                  {metadata: {name: "ztd-mgmt", labels: {"ztd.facis.io/plane": "management"}}},
                  {metadata: {name: "ztd-train"}}, {metadata: {name: "theirs", labels: {team: "x"}}},
                  {metadata: {name: "kube-system"}}]}' >"$1/namespaces.json"
  echo '{"items":[]}' >"$1/pods.json"
  echo '{"items":[]}' >"$1/workloads.json"
  echo '[]' >"$1/helm.json"
}
pods() { jq -s '{items: .}' >"$1/pods.json"; }
named() { jq --arg c "$1" '.spec.containers[0].name = $c | .status.containerStatuses[0].name = $c'; } # pod json: its container's name
declares() { # zone namespace release kind workload container image [container image]...: what helm get manifest prints
  local zone=$1 ns=$2 rel=$3 kind=$4 wl=$5; shift 5
  mkdir -p "$zone/manifests"
  { echo "---"; echo "# Source: chart/templates/x.yaml"
    jq -n --arg k "$kind" --arg w "$wl" --args '[$ARGS.positional | range(0; length; 2) as $i | {name: .[$i], image: .[$i + 1]}] as $c |
      {apiVersion: "apps/v1", kind: $k, metadata: {name: $w}} +
      (if $k == "Pod" then {spec: {containers: $c}}
       elif $k == "CronJob" then {spec: {jobTemplate: {spec: {template: {spec: {containers: $c}}}}}}
       else {spec: {template: {spec: {containers: $c}}}} end)' "$@"
  } >>"$zone/manifests/$ns.$rel.yaml"
}
deployment() { # [NS=namespace] name replicas ready image
  jq -n --arg ns "${NS:-ztd}" --arg n "$1" --argjson want "$2" --argjson ready "$3" --arg image "$4" \
    '{kind: "Deployment", metadata: {namespace: $ns, name: $n}, spec: {replicas: $want, template: {spec: {containers: [{name: "app", image: $image}]}}},
      status: {readyReplicas: $ready}}'
}
daemonset() { # name desired ready image
  jq -n --arg n "$1" --argjson want "$2" --argjson ready "$3" --arg image "$4" \
    '{kind: "DaemonSet", metadata: {namespace: "ztd", name: $n}, spec: {template: {spec: {containers: [{name: "app", image: $image}]}}},
      status: {desiredNumberScheduled: $want, numberReady: $ready}}'
}

# A zone that passes: two rc.2 images where their releases pin them, behind native sidecars, one on a
# named port with a plain-text body; an rc.5 token-store on HTTPS /healthz behind a registry with a
# port; a TSA-like pod with a git native sidecar and a migration init container; a third-party
# database by digest; a finished Job on an unknown image; a pod in a namespace named by --namespaces;
# containers named after their chart's image keys running those images, the TSA's mirrors among
# them; another project's pod and release.
good=$work/good
zone "$good"
{
  pod p-conn ztd-connector Running "$repo/connector@$K1" "$repo/connector@$K1" "$rewritten" "$(sidecar /readyz 8080)"
  pod p-part ztd-participant Running "$repo/participant@$K2" "$repo/participant@$K2" "$rewritten" "$(sidecar /health '"http"')" '[{"name":"http","containerPort":8085}]'
  pod p-ts ztd-token-store Running "localhost:5000/example/facis-zero-trust-demonstrator/token-store:0.1@$D3" "localhost:5000/example/facis-zero-trust-demonstrator/token-store@$D3" \
    '{"path":"/healthz","port":8443,"scheme":"HTTPS"}'
  pod p-job ztd-connector Succeeded "$repo/connector@$X" "$repo/connector@$X" null
  pod p-failed ztd-connector Failed "$repo/connector@$X" "$repo/connector@$X" null
  pod p-gw ztd-connector Running "$repo/connector@$D1" "$repo/connector@$D1" "$rewritten" "$(tcp_sidecar 9443)"
  pod p-plain ztd-connector Running "$repo/connector@$D1" "$repo/connector@$D1" null \
    | jq --arg image "docker.io/library/busybox:1@$Q" --arg id "docker.io/library/busybox@$Q" \
        '.spec.ephemeralContainers = [{name: "debugger", image: $image}] | .status.ephemeralContainerStatuses = [{name: "debugger", imageID: $id}]'
  pod p-side ztd-feed Running "$repo/connector@$D1" "$repo/connector@$D1" null \
    "[{\"name\":\"feed\",\"image\":\"$repo/participant@$D2\",\"restartPolicy\":\"Always\",\"readinessProbe\":{\"httpGet\":{\"path\":\"/readyz\",\"port\":9090}}}]"
  pod p-dslash ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" '{"path":"//127.0.0.1:1/readyz","port":8080}'
  pod p-dots ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" '{"path":"/x/../readyz","port":8080}'
  pod p-tsa ztd-tsa Running "$repo/connector@$D1" "$repo/connector@$D1" null \
    "[{\"name\":\"migrate\",\"image\":\"$repo/token-store@$D3\"},{\"name\":\"git\",\"image\":\"$repo/tsa-git@$G\",\"restartPolicy\":\"Always\",\"startupProbe\":{\"exec\":{\"command\":[\"true\"]}}}]"
  pod p-pg ztd-postgres Running "docker.io/library/postgres:16@$Q" "docker.io/library/postgres@$Q" null
  NS=ztd-train pod p-train ztd-train Running "$repo/tcr@$T" "$repo/tcr@$T" null
  NS=theirs pod p-other secret-project Running "docker.io/library/nginx:1" "docker.io/library/nginx@$X" null
  NS=theirs pod p-lookalike secret-project Running "docker.io/someone/connector:1" "docker.io/someone/connector@$X" null
  NS=theirs pod p-oldjob secret-project Succeeded "$repo/connector@$X" "$repo/connector@$X" null
  # As the charts render them: no instance label, a Deployment's pod (tcr's), bound by its release's manifest.
  OWNER=ReplicaSet/ztd-tcr-7f9c HASH=7f9c pod p-tcr "" Running "$repo/tcr@$T" "$repo/tcr@$T" '{"path":"/readyz","port":8080}' "$(sidecar /readyz 8080)" | named tcr
  OWNER=Job/ztd-puller-29001234 pod p-cron "" Running "$repo/connector@$D1" "$repo/connector@$D1" null
  NS=ztd-mgmt OWNER=ReplicaSet/ztd-tcr-7f9c HASH=7f9c pod p-tcr2 "" Running "docker.io/library/postgres:16@$Q" "docker.io/library/postgres@$Q" null | named tcr
  OWNER=ReplicaSet/ztd-guard-1a HASH=1a pod p-guard "" Running "$repo/participant@$D2" "$repo/participant@$D2" null | named envoy
  OWNER=ReplicaSet/ztd-tenant-2b HASH=2b pod p-tenant "" Running "docker.io/envoyproxy/envoy:v1@$Q" "docker.io/envoyproxy/envoy@$Q" '{"path":"/ready","port":8080}' | named data
  OWNER=StatefulSet/ztd-tsa-policy pod p-tsap "" Running "$repo/tsa-policy@$TSAP" "$repo/tsa-policy@$TSAP" null \
    "[{\"name\":\"nats\",\"image\":\"$repo/nats@$NATS\",\"restartPolicy\":\"Always\"}]" | named tsa
} | pods "$good"
declares "$good" ztd ztd-tcr Deployment ztd-tcr tcr "$repo/tcr@$T"
declares "$good" ztd ztd-puller CronJob ztd-puller app "$repo/connector@$D1"
declares "$good" ztd ztd-guard Deployment ztd-guard envoy "$repo/participant@$D2"
declares "$good" ztd ztd-tenant Deployment ztd-tenant data "docker.io/envoyproxy/envoy:v1@$Q"
declares "$good" ztd ztd-tsa-policy StatefulSet ztd-tsa-policy tsa "$repo/tsa-policy@$TSAP" nats "$repo/nats@$NATS"
body "$good" p-conn 8080 200 /readyz http '{"ready":true,"checks":{"database":"ok","openbao":true}}'
body "$good" p-part 8085 200 /health http 'OK'
body "$good" p-ts 8443 200 /healthz https '{"ready":true,"down":[]}'
body "$good" p-side 9090 200 /readyz http '{"ready":true}'
body "$good" p-dslash 8080 200 //127.0.0.1:1/readyz http '{"ready":true}'
body "$good" p-dots 8080 200 /x/../readyz http '{"ready":true}'
body "$good" p-tcr 8080 200 /readyz http '{"ready":true}'
{
  deployment connector 1 1 "$repo/connector@$K1"
  deployment postgres 1 1 "docker.io/library/postgres:16@$Q"
  NS=theirs deployment nginx 2 0 docker.io/library/nginx:1
  daemonset feed 3 3 "$repo/connector@$D1"
} | jq -s '{items: .}' >"$good/workloads.json"
jq -n '[{namespace: "ztd", name: "ztd-connector", chart: "connector-0.1.0-rc.5", status: "deployed", revision: 3},
        {namespace: "ztd", name: "ztd-token-store", chart: "token-store-0.1.0", status: "deployed", revision: "1"},
        {namespace: "ztd-mgmt", name: "ztd-mesh", chart: "istio-base-1.31.4", status: "deployed", revision: 2},
        {namespace: "ztd", name: "ztd-gone", chart: "connector-0.1.0-rc.4", status: "uninstalled", revision: 4},
        {namespace: "ztd", name: "ztd-tcr", chart: "tcr-0.1.0", status: "deployed", revision: 1},
        {namespace: "ztd", name: "ztd-tsa-policy", chart: "tsa-policy-0.1.0", status: "deployed", revision: 1},
        {namespace: "ztd", name: "ztd-guard", chart: "guard-0.1.0", status: "deployed", revision: 1},
        {namespace: "ztd", name: "ztd-tenant", chart: "tenant-0.1.0", status: "deployed", revision: 1},
        {namespace: "ztd", name: "ztd-puller", chart: "policy-puller-0.1.0", status: "deployed", revision: 1},
        {namespace: "theirs", name: "secret-project", chart: "nginx-1.2.3", status: "failed", revision: 1}]' >"$good/helm.json"

run() { # zone out args...: runs the check from $work, relative paths; sets rc and log
  local zone_dir=$1 out_dir=$2; shift 2
  log=$work/run-$((cases + 1)).log
  (cd "$work" && PATH="$work/bin:$PATH" FAKE="$zone_dir" FAKE_SERVE="$work/serve.py" FAKE_CERT="$work/tls.crt" FAKE_KEY="$work/tls.key" \
    KUBE_CONTEXT=stand-in EXPECTED_CLUSTER_UID=${UID_WANTED:-uid-1} PUBLIC_KEY=${KEY-cosign.pub} READYZ_TIMEOUT=5 \
    bash "$check" --out "$out_dir" "$@") >"$log" 2>&1
  rc=$?
}
# shellcheck disable=SC2054 # the commas are one argument's
known=(--known known/ --known-release rc2 --known-tag v9.9.9-rc.2 --known-namespace ztd --known-releases ztd-connector,ztd-participant,ztd-resource)

# ---- a zone that passes -------------------------------------------------------------------------
run "$good" out-good --manifest rc5 --tag v9.9.9-rc.5 --namespaces ztd-train "${known[@]}"
o=$work/out-good
expect "a zone that passes: exit 0" [ "$rc" = 0 ]
expect "a zone that passes: the verdict says PASS with two known differences" has "$o/verdict.txt" "PASS: "
expect "  two KNOWN" has "$o/verdict.txt" "2 known difference(s)"
expect "the project's namespaces: labelled and named" has "$o/cases.md" "PASS  1c 3 project namespace(s): ztd, ztd-mgmt, ztd-train (2 labelled ztd.facis.io/plane)"
expect "an rc.2 image pinned for its own release, in the known namespace, is KNOWN" has "$o/cases.md" "KNOWN 2a ztd/p-conn/app: connector@aaaaaaaaaaaa is a known difference, pinned for release ztd-connector in ztd"
expect "a pin in a subdirectory counts" has "$o/cases.md" "KNOWN 2a ztd/p-part/app"
expect "the image name is taken after a registry with a port" has "$o/cases.md" "PASS  2a ztd/p-ts/app: token-store@333333333333 is the v9.9.9-rc.5 image"
expect "a finished pod is listed, not judged" has "$o/cases.md" "INFO  2a ztd/p-job/app (connector): pod Succeeded, not judged"
expect "  a failed one too" has "$o/cases.md" "INFO  2a ztd/p-failed/app (connector): pod Failed, not judged"
expect "a third-party image that runs its digest passes" has "$o/cases.md" "PASS  2a ztd/p-pg/app: postgres@ffffffffffff runs the digest it is referenced by"
expect "  the sidecar's image too" has "$o/cases.md" "PASS  2a ztd/p-conn/istio-proxy: proxyv2@eeeeeeeeeeee runs the digest it is referenced by"
expect "an init container runs a demonstrator image: judged" has "$o/cases.md" "PASS  2a ztd/p-tsa/migrate: token-store@333333333333 is the v9.9.9-rc.5 image"
expect "  and has no readiness" lacks "$o/cases.md" "3a ztd/p-tsa/migrate"
expect "a native sidecar on a demonstrator image is judged in 2a" has "$o/cases.md" "PASS  2a ztd/p-tsa/git: tsa-git@444444444444 is the v9.9.9-rc.5 image"
expect "  and its readiness is the kubelet's, from the init container statuses" has "$o/cases.md" "PASS  3a ztd/p-tsa/git: native sidecar, no HTTP readiness probe; ready by the kubelet"
expect "the Istio sidecar's readiness is the kubelet's" has "$o/cases.md" "PASS  3a ztd/p-conn/istio-proxy: native sidecar, not a demonstrator image; ready by the kubelet"
expect "a third-party container's readiness is the kubelet's" has "$o/cases.md" "PASS  3a ztd/p-pg/app: not a demonstrator image; ready by the kubelet"
expect "a namespace named by --namespaces is judged" has "$o/cases.md" "PASS  2a ztd-train/p-train/app: tcr@555555555555 is the v9.9.9-rc.5 image"
expect "a TCP probe behind the sidecar is the kubelet's verdict, not a failure" has "$o/cases.md" "PASS  3a ztd/p-gw/app: its readiness probe behind the sidecar is not HTTP; ready by the kubelet"
expect "no HTTP probe: the kubelet's verdict" has "$o/cases.md" "PASS  3a ztd/p-plain/app: no HTTP readiness probe; ready by the kubelet"
expect "a DaemonSet with every pod ready passes" has "$o/cases.md" "PASS  3b DaemonSet ztd/feed: 3/3 ready"
expect "the registry host stays out of the records" lacks "$o/images.tsv" "localhost:5000"
expect "  docker.io's too" lacks "$o/images.tsv" "docker.io/"
expect "native sidecar: the application's probe is read behind it" has "$o/cases.md" "PASS  3a ztd/p-conn/app: /readyz 200 (database ok, openbao true)"
expect "native sidecar, named port, /health, plain body" has "$o/cases.md" "PASS  3a ztd/p-part/app: /health 200"
expect "  the stand-in was asked /health" has "$good/bodies/ztd.p-part.8085.seen" "/health"
expect "an HTTPS probe is read over HTTPS on its path" has "$o/cases.md" "PASS  3a ztd/p-ts/app: /healthz 200"
expect "  the read is recorded with curl's exit" has "$o/readyz/ztd.p-ts.app.http" "HTTP 200, curl exit 0"
expect "pods outside the project are counted: a finished one, or another project's image of the same name, fails nothing" \
  bash -c '[ "$2" = 0 ] && grep -qF "INFO  2b 3 pod(s) outside the project'"'"'s namespaces, not judged" "$1"' _ "$o/cases.md" "$rc"
expect "  not judged" lacks "$o/cases.md" "p-other"
expect "a container on the image its release declares for it passes, with no instance label" has "$o/cases.md" "PASS  2a ztd/p-tcr/tcr: tcr@555555555555 is the v9.9.9-rc.5 image"
expect "  and its readiness is read" has "$o/cases.md" "PASS  3a ztd/p-tcr/tcr: /readyz 200"
expect "  the sidecar the Istio injector adds to it is judged by its image alone" has "$o/cases.md" "PASS  2a ztd/p-tcr/istio-proxy: proxyv2@eeeeeeeeeeee runs the digest it is referenced by"
expect "a CronJob's pod is bound through its Job" has "$o/cases.md" "PASS  2a ztd/p-cron/app: connector@111111111111 is the v9.9.9-rc.5 image"
expect "a release declares the workloads of its own namespace: one of that name elsewhere is not bound" has "$o/cases.md" "PASS  2a ztd-mgmt/p-tcr2/tcr: postgres@ffffffffffff runs the digest it is referenced by"
expect "a release image the release declares (the zone's values chose it) is judged against the release" has "$o/cases.md" "PASS  2a ztd/p-guard/envoy: participant@222222222222 is the v9.9.9-rc.5 image"
expect "a third-party image the release declares is judged as third-party" has "$o/cases.md" "PASS  2a ztd/p-tenant/data: envoy@ffffffffffff runs the digest it is referenced by"
expect "  its readiness is the kubelet's" has "$o/cases.md" "PASS  3a ztd/p-tenant/data: not a demonstrator image; ready by the kubelet"
expect "a mirror at the digest its chart pins passes" has "$o/cases.md" "PASS  2a ztd/p-tsap/tsa: tsa-policy@${TSAP:7:12} is a mirror, at the digest deployment/helm/tsa-policy pins"
expect "  in a native sidecar too" has "$o/cases.md" "PASS  2a ztd/p-tsap/nats: nats@${NATS:7:12} is a mirror, at the digest deployment/helm/tsa-policy pins"
expect "the charts' pins are recorded, without registry hosts" \
  quiet jq -e -s 'any(.[]; .chart == "tsa-policy" and .name == "nats") and all(.[]; has("repository") | not)' "$o/chart-pins.jsonl"
expect "the releases of the reference charts are judged" has "$o/cases.md" "PASS  2c release ztd/ztd-token-store (token-store-0.1.0) deployed, revision 1; chart 0.1.0-rc.5 in the release"
expect "another release of the project's namespaces is judged too" has "$o/cases.md" "PASS  2c release ztd-mgmt/ztd-mesh (istio-base-1.31.4) deployed, revision 2; not a chart of the release"
expect "other projects' releases are counted, failed or not" has "$o/cases.md" "INFO  2c 1 release(s) outside the project's namespaces, not judged"
expect "  nor named in any record, nor their namespace" bash -c '! grep -rqE "secret-project|p-other|p-lookalike|p-oldjob|theirs" "$1"' _ "$o"
expect "helm is asked for every status (Helm 4: no status filter), past the default page" \
  bash -c 'grep -qF -- "list -A --max 100000" "$1" && ! grep -qE -- "--(deployed|failed|pending|superseded|uninstalling|uninstalled)" "$1"' _ "$good/helm.args"
expect "an uninstalled release kept in history is not judged" lacks "$o/cases.md" "ztd-gone"
expect "a path starting with // is read on the port-forward, as the path it is" \
  bash -c 'grep -qF "PASS  3a ztd/p-dslash/app: //127.0.0.1:1/readyz 200" "$1" && grep -qxF "//127.0.0.1:1/readyz" "$2"' _ "$o/cases.md" "$good/bodies/ztd.p-dslash.8080.seen"
expect "  a path with a dot segment is sent unfolded, as the kubelet sends it" has "$o/cases.md" "PASS  3a ztd/p-dots/app: /x/../readyz 200"
expect "an ephemeral container is judged in 2a" has "$o/cases.md" "PASS  2a ztd/p-plain/debugger: busybox@ffffffffffff runs the digest it is referenced by"
expect "  and has no readiness" lacks "$o/cases.md" "3a ztd/p-plain/debugger"
expect "a native sidecar on a demonstrator image with an HTTP probe is read over HTTP" has "$o/cases.md" "PASS  3a ztd/p-side/feed: /readyz 200"
expect "every workload of the project's namespaces is judged" has "$o/cases.md" "PASS  3b Deployment ztd/connector: 1/1 ready"
expect "  a third-party one too" has "$o/cases.md" "PASS  3b Deployment ztd/postgres: 1/1 ready"
expect "  another project's not" lacks "$o/cases.md" "nginx"
expect "the namespace, pod and Helm lists stay out of the records" \
  bash -c '[ ! -e "$1/pods.json" ] && [ ! -e "$1/helm.json" ] && [ ! -e "$1/namespaces.json" ] && ! grep -rq ISTIO_KUBE_APP_PROBERS "$1"' _ "$o"
expect "the records carry the marker" [ -f "$o/.zone-dependencies" ]
expect "environment.json names both releases, the namespaces and the known scope, not local paths" \
  quiet jq -e '.release == "v9.9.9-rc.5" and .knownDifferences.release == "v9.9.9-rc.2" and .knownDifferences.values == "known"
    and .knownDifferences.namespace == "ztd" and .knownDifferences.releases == ["ztd-connector", "ztd-participant", "ztd-resource"]
    and .namespaces == ["ztd", "ztd-mgmt", "ztd-train"] and (.clean | type) == "boolean" and .tools.helm != null' "$o/environment.json"
expect "  no absolute path in the records" bash -c '! grep -rqF "$2" "$1"' _ "$o" "$work"
expect "known.jsonl holds the pins of --known-releases only" \
  bash -c '[ "$(jq -s "map(.release) | unique" "$1/known.jsonl" -c)" = "[\"ztd-connector\",\"ztd-participant\",\"ztd-resource\"]" ]' _ "$o"

FAKE_HELM_VERSION=v3.19.0+g1234567 run "$good" out-helm3 --manifest rc5 --tag v9.9.9-rc.5 --namespaces ztd-train "${known[@]}"
expect "Helm 3 is asked for --all" bash -c '[ "$2" = 0 ] && grep -qF -- "list -A --all --max 100000" "$1"' _ "$good/helm.args" "$rc"

# A second run into the same records replaces them.
echo stale >"$o/stale"
run "$good" out-good --manifest rc5 --tag v9.9.9-rc.5 --namespaces ztd-train "${known[@]}"
expect "a second run replaces the records of the first" bash -c '[ "$2" = 0 ] && [ ! -e "$1/stale" ] && [ -f "$1/verdict.txt" ]' _ "$o" "$rc"

# The readiness reads go to the port-forward only: no proxy from the environment, no curl
# configuration file (one that turns every read into a HEAD, which the stand-in answers 501).
mkdir -p "$work/curlhome"; echo head >"$work/curlhome/.curlrc"
http_proxy=http://127.0.0.1:9 HTTPS_PROXY=http://127.0.0.1:9 ALL_PROXY=http://127.0.0.1:9 CURL_HOME="$work/curlhome" \
  run "$good" out-proxy --manifest rc5 --tag v9.9.9-rc.5 --namespaces ztd-train "${known[@]}"
expect "a proxy in the environment and a .curlrc change nothing" bash -c '[ "$2" = 0 ] && grep -qF "PASS  3a ztd/p-conn/app: /readyz 200" "$1/cases.md"' _ "$work/out-proxy" "$rc"

# The manifest is replaced after it was verified: the run goes on with what it verified.
cp -R "$work/rc5" "$work/rc5-swap"
jq '.images[0].digest = "'"$X"'"' "$work/rc5/release-manifest.json" >"$work/swapped.json"
FAKE_SWAP_FROM="$work/swapped.json" FAKE_SWAP_TO="$work/rc5-swap/release-manifest.json" \
  run "$good" out-swap --manifest rc5-swap --tag v9.9.9-rc.5 --namespaces ztd-train "${known[@]}"
expect "a manifest replaced during the run: the verified copy is judged" bash -c '[ "$2" = 0 ] && grep -qF "PASS  2a ztd/p-plain/app: connector@111111111111" "$1/cases.md"' _ "$work/out-swap" "$rc"
expect "  the replacement did happen" has "$work/rc5-swap/release-manifest.json" "$X"
expect "  and the hash recorded is the verified one's" \
  bash -c '[ "$(jq -r .manifestSha256 "$1/environment.json")" = "$( (sha256sum "$2" 2>/dev/null || shasum -a 256 "$2") | cut -d" " -f1)" ]' _ "$work/out-swap" "$work/rc5/release-manifest.json"

# Without --namespaces, the namespace with no label is outside: its demonstrator image fails the run.
run "$good" out-nons --manifest rc5 --tag v9.9.9-rc.5 "${known[@]}"
expect "a namespace of the project left out of --namespaces fails the run" \
  bash -c '[ "$2" = 1 ] && grep -qF "FAIL  2b 1 pod(s) outside the project'"'"'s namespaces run an image of the demonstrator" "$1/cases.md"' _ "$work/out-nons" "$rc"
expect "  its pods are counted, not judged" bash -c 'grep -qF "INFO  2b 4 pod(s) outside" "$1" && ! grep -qF "p-train" "$1"' _ "$work/out-nons/cases.md"
expect "  the namespace is named on the terminal only" bash -c 'grep -qF "repository runs: ztd-train" "$1" && ! grep -rqF "ztd-train" "$2"' _ "$log" "$work/out-nons"
# Another project's pod on a demonstrator image, and its release of a chart of the release: both
# fail the run (a namespace of the project left out, most likely), named on the terminal only.
cp -R "$good" "$work/outside"
{ jq -c '.items[]' "$good/pods.json"; NS=theirs pod p-coincident their-connector Running "$repo/connector@$X" "$repo/connector@$X" null; } | pods "$work/outside"
jq '. + [{namespace: "theirs", name: "their-connector", chart: "connector-1.0.0-rc.1", status: "failed", revision: 1}]' "$good/helm.json" >"$work/outside/helm.json"
run "$work/outside" out-outside --manifest rc5 --tag v9.9.9-rc.5 --namespaces ztd-train "${known[@]}"
o=$work/out-outside
expect "a demonstrator image outside the project's namespaces fails" \
  bash -c '[ "$2" = 1 ] && grep -qF "FAIL  2b 1 pod(s) outside the project'"'"'s namespaces run an image of the demonstrator" "$1/cases.md"' _ "$o" "$rc"
expect "  a release of a chart of the release outside them too, counted apart from the others" \
  bash -c 'grep -qF "FAIL  2c 1 release(s) of a chart of v9.9.9-rc.5 outside the project'"'"'s namespaces" "$1" && grep -qF "INFO  2c 2 release(s) outside" "$1"' _ "$o/cases.md"
expect "  their namespace is named on the terminal only" \
  bash -c 'grep -qF "repository runs: theirs" "$1" && grep -qF "chart of v9.9.9-rc.5: theirs" "$1"' _ "$log"
expect "  and in no record, nor their names" bash -c '! grep -rqE "secret-project|their-connector|p-coincident|p-other|p-lookalike|theirs" "$1"' _ "$o"

# ---- a zone that fails --------------------------------------------------------------------------
badz=$work/bad
zone "$badz"
{
  pod q-conn ztd-other Running "$repo/connector@$K1" "$repo/connector@$K1" null
  NS=ztd-mgmt pod q-ns ztd-connector Running "$repo/connector@$K1" "$repo/connector@$K1" null
  NS=ztd-mgmt pod q-vp verification-postgres Running "$repo/token-store@$K3" "$repo/token-store@$K3" null
  pod q-vp2 verification-postgres Running "$repo/token-store@$K3" "$repo/token-store@$K3" null
  pod q-ts ztd-token-store Running "$repo/token-store@$K3" "$repo/token-store@$K3" null
  pod q-pend ztd-participant Pending "$repo/participant@$D2" "" '{"path":"/readyz","port":8080}'
  pod q-down ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" '{"path":"/readyz","port":8080}'
  pod q-arr ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" '{"path":"/readyz","port":8080}'
  pod q-404 ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" '{"path":"/health","port":8080}'
  pod q-nosc ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" "$rewritten"
  pod q-gone ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" '{"path":"/readyz","port":8080}'
  pod q-drain ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" '{"path":"/readyz","port":8080}'
  pod q-cut ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" '{"path":"/readyz","port":8080}'
  pod q-slow ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" '{"path":"/readyz","port":8080}'
  pod q-res ztd-resource Running "$repo/protected-resource@$KX" "$repo/protected-resource@$KX" null
  pod q-init ztd-token-store Running "$repo/token-store@$D3" "$repo/token-store@$D3" null "[{\"name\":\"migrate\",\"image\":\"$repo/token-store@$X\"}]"
  pod q-unready ztd-token-store Running "$repo/token-store@$D3" "$repo/token-store@$D3" null '[]' '[]' false
  pod q-git ztd-tsa Running "$repo/connector@$D1" "$repo/connector@$D1" null \
    "[{\"name\":\"git\",\"image\":\"$repo/tsa-git@$G\",\"restartPolicy\":\"Always\",\"x-ready\":false}]"
  pod q-tag ztd-cache Running "docker.io/library/redis:7" "docker.io/library/redis@$Q" null
  pod q-other ztd-cache Running "docker.io/library/redis:7@$Q" "docker.io/library/redis@$X" null
  pod q-mirror ztd-connector Running "mirror.example/connector@$X" "mirror.example/connector@$X" null
  pod q-cpin ztd-connector Running "$repo/token-store@$K3" "$repo/token-store@$K3" null
  pod q-escape ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" '{"path":"@127.0.0.1:1/readyz","port":8080}'
  pod q-trail ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" '{"path":"/readyz","port":8080}'
  pod q-trail2 ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" '{"path":"/readyz","port":8080}'
  pod q-trail3 ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" '{"path":"/readyz","port":8080}'
  pod q-trail4 ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" '{"path":"/readyz","port":8080}'
  pod q-eph ztd-connector Running "$repo/connector@$D1" "$repo/connector@$D1" null \
    | jq '.spec.ephemeralContainers = [{name: "debugger", image: "docker.io/library/busybox:1"}] | .status.ephemeralContainerStatuses = [{name: "debugger", imageID: "docker.io/library/busybox@'"$Q"'"}]'
  pod q-pgdown ztd-postgres Running "docker.io/library/postgres:16@$Q" "docker.io/library/postgres@$Q" null '[]' '[]' false
  OWNER=ReplicaSet/ztd-tcr-7f9c HASH=7f9c pod q-swap "" Running "docker.io/library/postgres:16@$Q" "docker.io/library/postgres@$Q" '{"path":"/readyz","port":8080}' | named tcr
  OWNER=ReplicaSet/ztd-tcr-7f9c HASH=7f9c pod q-demo "" Running "$repo/connector@$D1" "$repo/connector@$D1" null | named tcr
  OWNER=ReplicaSet/ztd-tcr-abcd HASH=7f9c pod q-hash "" Running "docker.io/library/postgres:16@$Q" "docker.io/library/postgres@$Q" null | named tcr
  OWNER=StatefulSet/ztd-store pod q-sts "" Running "$repo/participant@$D2" "$repo/participant@$D2" null
  OWNER=ReplicaSet/ztd-tcr-7f9c HASH=7f9c pod q-extra "" Running "$repo/tcr@$T" "$repo/tcr@$T" null \
    "[{\"name\":\"extra\",\"image\":\"docker.io/library/busybox:1@$Q\",\"restartPolicy\":\"Always\"},
      {\"name\":\"istio-init\",\"image\":\"$proxy\"},{\"name\":\"istio-validation\",\"image\":\"$proxy\"}]" | named tcr
  OWNER=Job/ztd-puller-29001234 pod q-cron "" Running "docker.io/library/busybox:1@$Q" "docker.io/library/busybox@$Q" null
  pod q-nats "" Running "$repo/nats@$X" "$repo/nats@$X" null | named nats
  OWNER=StatefulSet/ztd-tsa-policy pod q-natsx "" Running "$repo/nats@$NATS" "$repo/nats@$NATS" null | named tsa
  pod q-nl ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" '{"path":"/readyz\n","port":8080}'
} | pods "$badz"
body "$badz" q-drain 8080 200 /readyz http '{"ready":true,"draining":true}'
body "$badz" q-down 8080 503 /readyz http '{"ready":false,"down":["postgres"],"checks":{"postgres":"unreachable"}}'
body "$badz" q-arr 8080 200 /readyz http '{"checks":["postgres"]}'
body "$badz" q-404 8080 200 /readyz http '{"ready":true}'
body "$badz" q-cut 8080 200 /readyz http '{"ready":true}' '{"truncate":true}'
body "$badz" q-slow 8080 200 /readyz http '{"ready":true}' '{"sleep":7}'
body "$badz" q-escape 8080 200 /readyz http '{"ready":true}'
body "$badz" q-swap 8080 200 /readyz http '{"ready":false}'
body "$badz" q-nl 8080 200 /readyz http '{"ready":true}'
body "$badz" q-trail 8080 200 /readyz http '{"ready":false} 5'
body "$badz" q-trail2 8080 200 /readyz http '{"ready":false}x'
body "$badz" q-trail3 8080 200 /readyz http ' {"ready":false'
body "$badz" q-trail4 8080 200 /readyz http "$(printf '\xef\xbb\xbf')"'[{ready:false}]'
{
  deployment connector 2 1 "$repo/connector@$D1"
  deployment postgres 1 0 "docker.io/library/postgres:16@$Q"
  daemonset feed 3 2 "$repo/connector@$D1"
} | jq -s '{items: .}' >"$badz/workloads.json"
jq -n '[{namespace: "ztd", name: "ztd-connector", chart: "connector-0.1.0-rc.5", status: "failed", revision: 2},
        {namespace: "ztd-mgmt", name: "ztd-mesh", chart: "istio-base-1.31.4", status: "pending-upgrade", revision: 3},
        {namespace: "ztd-mgmt", name: "ztd-lost", chart: "token-store-0.1.0-rc.5", status: "unknown", revision: 1},
        {namespace: "ztd", name: "ztd-tcr", chart: "tcr-0.1.0-rc.5", status: "deployed", revision: 1},
        {namespace: "ztd", name: "ztd-tsa-policy", chart: "tsa-policy-0.1.0", status: "deployed", revision: 1},
        {namespace: "ztd", name: "ztd-store", chart: "token-store-0.1.0", status: "deployed", revision: 1},
        {namespace: "ztd", name: "ztd-puller", chart: "policy-puller-0.1.0", status: "deployed", revision: 1}]' >"$badz/helm.json"
declares "$badz" ztd ztd-tcr Deployment ztd-tcr tcr "$repo/tcr@$T"
declares "$badz" ztd ztd-tsa-policy StatefulSet ztd-tsa-policy tsa "$repo/tsa-policy@$TSAP" nats "$repo/nats@$NATS"
declares "$badz" ztd ztd-store StatefulSet ztd-store app "$repo/token-store@$D3"
declares "$badz" ztd ztd-puller CronJob ztd-puller app "$repo/connector@$D1"
run "$badz" out-bad --manifest rc5 --tag v9.9.9-rc.5 "${known[@]}"
o=$work/out-bad
expect "a zone that fails: exit 1" [ "$rc" = 1 ]
expect "  the verdict says FAIL" has "$o/verdict.txt" "FAIL: "
expect "an rc.2 image pinned for another release is not KNOWN" has "$o/cases.md" "FAIL  2a ztd/q-conn/app: connector@aaaaaaaaaaaa is neither the v9.9.9-rc.5 image nor a known difference (pinned for release ztd-connector in ztd; this pod: release ztd-other in ztd)"
expect "a release of --known-releases in another namespace is not KNOWN" has "$o/cases.md" "FAIL  2a ztd-mgmt/q-ns/app: connector@aaaaaaaaaaaa is neither the v9.9.9-rc.5 image nor a known difference (pinned for release ztd-connector in ztd; this pod: release ztd-connector in ztd-mgmt)"
expect "a release with a values file that is not one of --known-releases is not KNOWN" has "$o/cases.md" "FAIL  2a ztd-mgmt/q-vp/app: token-store@cccccccccccc is neither the v9.9.9-rc.5 image nor a known difference"
expect "  in the known namespace too" has "$o/cases.md" "FAIL  2a ztd/q-vp2/app: token-store@cccccccccccc is neither the v9.9.9-rc.5 image nor a known difference"
expect "a release whose values file --known-releases does not name gets no known difference" has "$o/cases.md" "FAIL  2a ztd/q-ts/app: token-store@cccccccccccc is neither the v9.9.9-rc.5 image nor a known difference"
expect "a pin in a comment is no pin, in the pod's own release" has "$o/cases.md" "FAIL  2a ztd/q-cpin/app: token-store@cccccccccccc is neither the v9.9.9-rc.5 image nor a known difference"
expect "  and their lines name no pin" lacks "$o/cases.md" "token-store@cccccccccccc is neither the v9.9.9-rc.5 image nor a known difference ("
expect "a probe path that is not a path fails, and nothing is read" \
  bash -c 'grep -qF "FAIL  3a ztd/q-escape/app: the readiness probe'"'"'s path does not start with /" "$1" && [ ! -e "$2" ]' _ "$o/cases.md" "$badz/bodies/ztd.q-escape.8080.seen"
expect "a probe path ending in a newline fails, and nothing is read" \
  bash -c 'grep -qF "FAIL  3a ztd/q-nl/app: the readiness probe'"'"'s path does not start with /" "$1" && [ ! -e "$2" ]' _ "$o/cases.md" "$badz/bodies/ztd.q-nl.8080.seen"
expect "a container running another image than its release declares for it fails" has "$o/cases.md" "FAIL  2a ztd/q-swap/tcr: runs library/postgres:16@$Q, not the image release ztd-tcr declares for it (example/facis-zero-trust-demonstrator/tcr@$T)"
expect "  even a third-party image by its own digest; and its readiness is read over HTTP" has "$o/cases.md" "FAIL  3a ztd/q-swap/tcr: /readyz 200 (ready false)"
expect "  another image of the release too" has "$o/cases.md" "FAIL  2a ztd/q-demo/tcr: runs example/facis-zero-trust-demonstrator/connector@$D1, not the image release ztd-tcr declares for it"
expect "  a StatefulSet's pod too" has "$o/cases.md" "FAIL  2a ztd/q-sts/app: runs example/facis-zero-trust-demonstrator/participant@$D2, not the image release ztd-store declares for it"
expect "a container added to a declared workload fails" has "$o/cases.md" "FAIL  2a ztd/q-extra/extra: runs library/busybox:1@$Q in a container release ztd-tcr does not declare"
expect "  its declared container still passes" has "$o/cases.md" "PASS  2a ztd/q-extra/tcr: tcr@555555555555 is the v9.9.9-rc.5 image"
expect "  the Istio injector's init containers are judged by their image alone" \
  bash -c 'grep -qF "PASS  2a ztd/q-extra/istio-init: proxyv2@eeeeeeeeeeee runs the digest" "$1" && grep -qF "PASS  2a ztd/q-extra/istio-validation: proxyv2@eeeeeeeeeeee runs the digest" "$1"' _ "$o/cases.md"
expect "a CronJob's pod on another image than its release declares fails" has "$o/cases.md" "FAIL  2a ztd/q-cron/app: runs library/busybox:1@$Q, not the image release ztd-puller declares for it"
expect "a ReplicaSet whose name does not end in the pod's hash binds nothing" has "$o/cases.md" "PASS  2a ztd/q-hash/tcr: postgres@ffffffffffff runs the digest it is referenced by"
expect "a mirror at a digest no chart pins fails" has "$o/cases.md" "FAIL  2a ztd/q-nats/nats: nats@999999999999 is neither the v9.9.9-rc.5 image nor a known difference"
expect "a mirror in a container its release declares another image for fails" has "$o/cases.md" "FAIL  2a ztd/q-natsx/tsa: runs example/facis-zero-trust-demonstrator/nats@$NATS, not the image release ztd-tsa-policy declares for it"
expect "a 200 whose JSON object has more after it fails" has "$o/cases.md" "FAIL  3a ztd/q-trail/app: /readyz 200 (the body is not one JSON object)"
expect "  text after it too" has "$o/cases.md" "FAIL  3a ztd/q-trail2/app: /readyz 200 (the body is not one JSON object)"
expect "  a body that starts as an object and does not parse too" has "$o/cases.md" "FAIL  3a ztd/q-trail3/app: /readyz 200 (the body is not one JSON object)"
expect "  one that starts as an array after a byte order mark too" has "$o/cases.md" "FAIL  3a ztd/q-trail4/app: /readyz 200 (the body is not one JSON object)"
expect "an ephemeral container by tag fails" has "$o/cases.md" "FAIL  2a ztd/q-eph/debugger: library/busybox:1 is not referenced by digest"
expect "a release in status unknown is not listed by Helm, so not judged (a limit)" lacks "$o/cases.md" "ztd-lost"
expect "a pending pod runs no image: FAIL in 2a" has "$o/cases.md" "FAIL  2a ztd/q-pend/app (participant): runs no image yet (pod Pending)"
expect "  and in 3a" has "$o/cases.md" "FAIL  3a ztd/q-pend/app: pod Pending, not running"
expect "a dependency down fails" has "$o/cases.md" "FAIL  3a ztd/q-down/app: /readyz 503 (ready false, down: postgres, postgres: unreachable)"
expect "checks it does not understand fail" has "$o/cases.md" 'FAIL  3a ztd/q-arr/app: /readyz 200 (checks not understood: ["postgres"])'
expect "the probe's own path is asked, and a 404 fails" has "$o/cases.md" "FAIL  3a ztd/q-404/app: /health 404"
expect "a sidecar probe with no application probe behind it fails" has "$o/cases.md" "FAIL  3a ztd/q-nosc/app: the probe is the sidecar's"
expect "a port-forward that does not start fails" has "$o/cases.md" "FAIL  3a ztd/q-gone/app: port-forward to 8080 did not start"
expect "a 200 with its body cut short fails" has "$o/cases.md" "FAIL  3a ztd/q-cut/app: /readyz 200, the read did not complete (curl exit 18)"
expect "a 200 whose body does not come in time fails" has "$o/cases.md" "FAIL  3a ztd/q-slow/app: /readyz 200, the read did not complete (curl exit 28)"
expect "a release not deployed fails" has "$o/cases.md" "FAIL  2c release ztd/ztd-connector (connector-0.1.0-rc.5) is failed, revision 2"
expect "  another release of the project's namespaces too" has "$o/cases.md" "FAIL  2c release ztd-mgmt/ztd-mesh (istio-base-1.31.4) is pending-upgrade, revision 3"
expect "a workload short of replicas fails" has "$o/cases.md" "FAIL  3b Deployment ztd/connector: 1/2 ready"
expect "  a third-party one too" has "$o/cases.md" "FAIL  3b Deployment ztd/postgres: 0/1 ready"
expect "  a DaemonSet too" has "$o/cases.md" "FAIL  3b DaemonSet ztd/feed: 2/3 ready"
expect "draining fails" has "$o/cases.md" "FAIL  3a ztd/q-drain/app: /readyz 200 (draining)"
expect "a pin for the right release that is no image of the known release is not KNOWN" has "$o/cases.md" "FAIL  2a ztd/q-res/app: protected-resource@dddddddddddd is neither the v9.9.9-rc.5 image nor a known difference (pinned for release ztd-resource in ztd, not an image of the known release; this pod: release ztd-resource in ztd)"
expect "an init container on another digest fails" has "$o/cases.md" "FAIL  2a ztd/q-init/migrate: token-store@999999999999 is neither"
expect "not ready by the kubelet fails" has "$o/cases.md" "FAIL  3a ztd/q-unready/app: no HTTP readiness probe; not ready by the kubelet"
expect "a native sidecar not ready fails" has "$o/cases.md" "FAIL  3a ztd/q-git/git: native sidecar, no HTTP readiness probe; not ready by the kubelet"
expect "a third-party container not ready fails" has "$o/cases.md" "FAIL  3a ztd/q-pgdown/app: not a demonstrator image; not ready by the kubelet"
expect "a third-party image by tag fails" has "$o/cases.md" "FAIL  2a ztd/q-tag/app: library/redis:7 is not referenced by digest"
expect "a third-party image running another digest fails" has "$o/cases.md" "FAIL  2a ztd/q-other/app: redis runs 999999999999, not the digest ffffffffffff it is referenced by"
expect "an image named as one of the release's, from another repository, is judged against the release" has "$o/cases.md" "FAIL  2a ztd/q-mirror/app: connector@999999999999 is neither"
expect "kubectl's own words stay out of the records" lacks "$o/cases.md" "nothing listens"
manifest "$work/rc5n" v9.9.9-rc.5 "$(jq -c --arg d "$D1" '.images + [{name: "nats", digest: $d}]' "$work/rc5/release-manifest.json")"
run "$good" out-rc5n --manifest rc5n --tag v9.9.9-rc.5 --namespaces ztd-train "${known[@]}"
expect "an image of the release is judged against it, never as a mirror" \
  bash -c '[ "$2" = 1 ] && grep -qF "FAIL  2a ztd/p-tsap/nats: nats@${3:7:12} is neither the v9.9.9-rc.5 image" "$1/cases.md"' _ "$work/out-rc5n" "$rc" "$NATS"
run "$badz" out-bad-nokn --manifest rc5 --tag v9.9.9-rc.5
expect "without --known an rc.2 image fails" has "$work/out-bad-nokn/cases.md" "FAIL  2a ztd/q-conn/app: connector@aaaaaaaaaaaa is not the v9.9.9-rc.5 image"
run "$good" out-nsmissing --manifest rc5 --tag v9.9.9-rc.5 --namespaces ztd-train,ztd-nowhere "${known[@]}"
expect "a namespace named by --namespaces that does not exist fails" \
  bash -c '[ "$2" = 1 ] && grep -qF "FAIL  1c namespace ztd-nowhere, named by --namespaces, does not exist" "$1/cases.md"' _ "$work/out-nsmissing" "$rc"
cp -R "$good" "$work/nolabel"; jq '.items |= map(del(.metadata.labels["ztd.facis.io/plane"]))' "$good/namespaces.json" >"$work/nolabel/namespaces.json"
run "$work/nolabel" out-nolabel --manifest rc5 --tag v9.9.9-rc.5
expect "no project namespace at all fails" \
  bash -c '[ "$2" = 1 ] && grep -qF "FAIL  1c no project namespace" "$1/cases.md" && grep -qF "FAIL  2a no container of the project" "$1/cases.md"' _ "$work/out-nolabel" "$rc"

# ---- runs that must not judge -------------------------------------------------------------------
stopped() { # what out: exit 2 and nothing written to out
  expect "$1: exit 2" [ "$rc" = 2 ]
  expect "  and no records" [ ! -e "$work/$2" ]
}
UID_WANTED=uid-2 run "$good" out-uid --manifest rc5 --tag v9.9.9-rc.5
stopped "another cluster" out-uid
expect "  it says so" has "$log" "is not the expected cluster"
cp -R "$work/rc5" "$work/rc5-tampered"
jq '.images[0].digest = "'"$X"'"' "$work/rc5/release-manifest.json" >"$work/rc5-tampered/release-manifest.json"
run "$good" out-tamper --manifest rc5-tampered --tag v9.9.9-rc.5
stopped "a tampered manifest" out-tamper
run "$good" out-tag --manifest rc5 --tag v9.9.9-rc.4
stopped "a manifest of another release than --tag" out-tag
expect "  it says which" has "$log" "it is that of 'v9.9.9-rc.5', not v9.9.9-rc.4"
run "$good" out-ktag --manifest rc5 --tag v9.9.9-rc.5 --known known --known-release rc2 --known-tag v9.9.9-rc.1 --known-namespace ztd --known-releases ztd-connector
stopped "a known release other than --known-tag" out-ktag
manifest "$work/rc5-evil" v9.9.9-rc.5 '[]' docs/contracts/keys/evil.pub
KEY="" run "$good" out-key --manifest rc5-evil --tag v9.9.9-rc.5
stopped "a manifest naming a key that is not a release key" out-key
expect "  it says so" has "$log" "not one of the committed release keys"
KEY="" run "$good" out-interim --manifest rc5 --tag v9.9.9-rc.5
stopped "a manifest naming no key, verified against the interim key" out-interim
expect "  the interim key was the one tried" has "$log" "does not verify against docs/contracts/keys/interim-cosign.pub"
run "$good" out-args --manifest rc5 --tag v9.9.9-rc.5 --known known --known-release rc2 --known-tag v9.9.9-rc.2 --known-releases ztd-connector
stopped "--known without --known-namespace" out-args
run "$good" out-args3 --manifest rc5 --tag v9.9.9-rc.5 --known known --known-release rc2 --known-tag v9.9.9-rc.2 --known-namespace ztd
stopped "--known without --known-releases" out-args3
run "$good" out-args4 --manifest rc5 --tag v9.9.9-rc.5 --known known --known-release rc2 --known-tag v9.9.9-rc.2 --known-namespace ztd --known-releases 'ztd-connector,ztd-*'
stopped "--known-releases with a pattern" out-args4
run "$good" out-norel-file --manifest rc5 --tag v9.9.9-rc.5 --known known --known-release rc2 --known-tag v9.9.9-rc.2 --known-namespace ztd --known-releases ztd-connector,ztd-postgres
stopped "--known-releases naming a release with no values file" out-norel-file
expect "  it says which" has "$log" "holds no ztd-postgres.yaml"
run "$good" out-kns --manifest rc5 --tag v9.9.9-rc.5 --known known --known-release rc2 --known-tag v9.9.9-rc.2 --known-namespace theirs --known-releases ztd-connector
stopped "--known-namespace outside the project's namespaces" out-kns
run "$good" out-nsarg --manifest rc5 --tag v9.9.9-rc.5 --namespaces 'ztd-train,Other'
stopped "--namespaces with a name that is no namespace name" out-nsarg
run "$good" out-args2 --manifest rc5
stopped "no --tag" out-args2
cp -R "$good" "$work/down"; touch "$work/down/pods.down"
run "$work/down" out-down --manifest rc5 --tag v9.9.9-rc.5
stopped "the pods could not be listed" out-down
cp -R "$good" "$work/broken"; echo '{"items": [' >"$work/broken/workloads.json"
run "$work/broken" out-broken --manifest rc5 --tag v9.9.9-rc.5
stopped "an unexpected error half-way (a workload list that is not JSON)" out-broken
expect "  it says it stopped" has "$log" "stopped by an unexpected error"
cp -R "$good" "$work/norel"; jq '[.[] | select(.namespace == "theirs" or .name == "ztd-mesh")]' "$good/helm.json" >"$work/norel/helm.json"
run "$work/norel" out-norel --manifest rc5 --tag v9.9.9-rc.5 "${known[@]}"
expect "no release of the reference charts in the project's namespaces fails, whatever runs elsewhere" \
  bash -c '[ "$2" = 1 ] && grep -qF "FAIL  2c no Helm release of a chart of v9.9.9-rc.5 in the project" "$1/cases.md"' _ "$work/out-norel" "$rc"
tree() { # dir: a copy of the script and the charts
  mkdir -p "$1/scripts/verify-zone-dependencies" "$1/deployment"
  cp "$check" "$here/yaml-images.py" "$1/scripts/verify-zone-dependencies/"; cp -R "$here/../../deployment/helm" "$1/deployment/"
}
check_real=$check
tree "$work/norepo"; check=$work/norepo/scripts/verify-zone-dependencies/check.sh
run "$good" out-norepo --manifest rc5 --tag v9.9.9-rc.5 "${known[@]}"
stopped "a tree git cannot read" out-norepo
expect "  it says so" has "$log" "git ls-tree failed"
check=$check_real; tree "$work/repo"; check=$work/repo/scripts/verify-zone-dependencies/check.sh
git -C "$work/repo" init -q && git -C "$work/repo" add -A && git -C "$work/repo" -c user.name=t -c user.email=t@example.invalid commit -qm tree
# A chart that is not committed pins nothing.
mkdir -p "$work/repo/deployment/helm/zz-local"; echo "image: {repository: $repo/evil, digest: \"$X\"}" >"$work/repo/deployment/helm/zz-local/values.yaml"
cp -R "$good" "$work/evil"; { jq -c '.items[]' "$good/pods.json"; pod p-evil "" Running "$repo/evil@$X" "$repo/evil@$X" null; } | pods "$work/evil"
run "$work/evil" out-evil --manifest rc5 --tag v9.9.9-rc.5 --namespaces ztd-train "${known[@]}"
expect "a chart's pin that is not committed is no mirror" \
  bash -c '[ "$2" = 1 ] && grep -qF "FAIL  2a ztd/p-evil/app: evil@999999999999 is neither" "$1/cases.md"' _ "$work/out-evil" "$rc"
# Nor one staged and not committed: the pins are HEAD's.
echo "evil2: {repository: $repo/evil2, digest: \"$X\"}" >>"$work/repo/deployment/helm/tcr/values.yaml"; git -C "$work/repo" add -A
cp -R "$good" "$work/evil2"; { jq -c '.items[]' "$good/pods.json"; pod p-evil2 "" Running "$repo/evil2@$X" "$repo/evil2@$X" null; } | pods "$work/evil2"
run "$work/evil2" out-evil2 --manifest rc5 --tag v9.9.9-rc.5 --namespaces ztd-train "${known[@]}"
expect "  nor a pin staged and not committed" \
  bash -c '[ "$2" = 1 ] && grep -qF "FAIL  2a ztd/p-evil2/app: evil2@999999999999 is neither" "$1/cases.md"' _ "$work/out-evil2" "$rc"
echo 'image: [' >"$work/repo/deployment/helm/tcr/values.yaml"
git -C "$work/repo" -c user.name=t -c user.email=t@example.invalid commit -qam broken
run "$good" out-nocharts --manifest rc5 --tag v9.9.9-rc.5 "${known[@]}"
check=$check_real
stopped "charts whose values cannot be read" out-nocharts
expect "  it says so" has "$log" "the charts' pins could not be read from deployment/helm"
cp -R "$good" "$work/nomanifest"; touch "$work/nomanifest/manifest.down"
run "$work/nomanifest" out-nomanifest --manifest rc5 --tag v9.9.9-rc.5 --namespaces ztd-train "${known[@]}"
stopped "a release whose manifest cannot be read" out-nomanifest
expect "  it says which" has "$log" "the manifest of release ztd/ztd-connector could not be read"
cp -R "$good" "$work/badmanifest"; echo 'kind: [' >"$work/badmanifest/manifests/ztd.ztd-tcr.yaml"
run "$work/badmanifest" out-badmanifest --manifest rc5 --tag v9.9.9-rc.5 --namespaces ztd-train "${known[@]}"
stopped "a release manifest that is not YAML" out-badmanifest
expect "  it says which" has "$log" "the manifest of release ztd/ztd-tcr could not be read as YAML"
mkdir -p "$work/out-theirs"; echo keep >"$work/out-theirs/theirs"; echo PASS >"$work/out-theirs/verdict.txt"
run "$good" out-theirs --manifest rc5 --tag v9.9.9-rc.5
expect "an --out with someone else's files is refused (exit 2)" [ "$rc" = 2 ]
expect "  and left as it was" has "$work/out-theirs/theirs" keep

echo "$((cases - failures))/$cases cases passed"
exit "$failures"
