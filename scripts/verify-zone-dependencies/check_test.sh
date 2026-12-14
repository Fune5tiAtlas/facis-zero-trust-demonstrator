#!/usr/bin/env bash
# shellcheck disable=SC2016,SC2329 # bash -c bodies take their values as arguments; helpers run through expect
# The cases of scripts/verify-zone-dependencies/check.sh against stand-ins: a kubectl that answers
# from fixture files and serves each readiness body on a loopback port (HTTP or HTTPS) for its
# port-forward, and a helm that lists fixture releases. The manifests are signed with a throwaway key
# by the real cosign, as the release workflow signs them (no transparency log). A PASS the zone has
# not earned is the failure this file looks for: an image pinned for another release taken as known,
# a pod that runs nothing taken as ready, a probe read on the wrong path, a run that stopped half-way
# leaving records.
#
#   scripts/verify-zone-dependencies/check_test.sh
#
# Needs bash, jq, curl, cosign, openssl, git and python3. No cluster, and no network beyond 127.0.0.1.
# Exit status: the number of failed cases; 64 when a tool is missing.
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
check=$here/check.sh
for tool in jq curl cosign openssl git python3; do command -v "$tool" >/dev/null || { echo "check_test: missing tool: $tool" >&2; exit 64; }; done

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

# ---- the stand-ins ----------------------------------------------------------------------------
mkdir -p "$work/bin"
cat >"$work/serve.py" <<'EOF'
"""Serve one readiness body for a port-forward: {"code", "path", "scheme", "body"} from a file.
Any other path answers 404. Prints the line kubectl port-forward prints, then serves until killed."""
import http.server, json, os, ssl, sys

spec = json.load(open(sys.argv[1]))
seen = sys.argv[1] + ".seen"

class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        with open(seen, "a") as f:
            f.write(self.path + "\n")
        code = spec["code"] if self.path == spec["path"] else 404
        body = spec["body"].encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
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
  "get pods -A -o json") [ ! -f "$FAKE/pods.down" ] || { echo "error: the server is down" >&2; exit 1; }; cat "$FAKE/pods.json"; exit ;;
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
  "version --short") echo v0.0.0-stand-in ;;
  *" list "*) echo "$*" >"$FAKE/helm.args"; cat "$FAKE/helm.json" ;;
  *) echo "helm stand-in: unexpected $*" >&2; exit 99 ;;
esac
EOF
chmod +x "$work/bin/kubectl" "$work/bin/helm"
openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=localhost -days 1 \
  -keyout "$work/tls.key" -out "$work/tls.crt" >/dev/null 2>&1 || { echo "check_test: openssl could not make a certificate" >&2; exit 64; }
(cd "$work" && COSIGN_PASSWORD="" cosign generate-key-pair >/dev/null 2>&1) || { echo "check_test: cosign could not make a key pair" >&2; exit 64; }

# ---- the releases -------------------------------------------------------------------------------
# rc.5, the reference: connector D1, participant D2, token-store D3. rc.2, the known release:
# connector K1, participant K2, token-store K3.
D1=$(digest 1) D2=$(digest 2) D3=$(digest 3) K1=$(digest a) K2=$(digest b) K3=$(digest c) KX=$(digest d) X=$(digest 9)
manifest() { # dir tag images-json [publicKey]
  mkdir -p "$1"
  jq -n --arg tag "$2" --argjson images "$3" --arg key "${4:-}" \
    '{tag: $tag, version: ($tag | ltrimstr("v")), images: $images,
      charts: [{name: "connector", version: "0.1.0-rc.5"}, {name: "token-store", version: "0.1.0-rc.5"}]}
     + (if $key == "" then {} else {publicKey: $key} end)' >"$1/release-manifest.json"
  (cd "$work" && COSIGN_PASSWORD="" cosign sign-blob --yes --key cosign.key --tlog-upload=false --new-bundle-format=false \
    --output-signature "$1/release-manifest.json.sig" "$1/release-manifest.json" >/dev/null 2>&1)
}
manifest "$work/rc5" v9.9.9-rc.5 "[{\"name\":\"connector\",\"digest\":\"$D1\"},{\"name\":\"participant\",\"digest\":\"$D2\"},{\"name\":\"token-store\",\"digest\":\"$D3\"}]"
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
echo "pins nothing" >"$work/known/README.md"

# ---- the zones ----------------------------------------------------------------------------------
# pod NAME RELEASE PHASE IMAGE IMAGE_ID PROBE [INIT_CONTAINERS] [PORTS] [READY]: one pod in namespace
# ztd; the container is ready by the kubelet when it runs an image in a running pod, unless READY says.
pod() {
  jq -n --arg n "$1" --arg r "$2" --arg phase "$3" --arg image "$4" --arg id "$5" --argjson probe "$6" \
    --argjson init "${7:-[]}" --argjson ports "${8:-[]}" --arg ready "${9:-}" '
    {metadata: {namespace: "ztd", name: $n, labels: (if $r == "" then {} else {"app.kubernetes.io/instance": $r} end)},
     spec: {initContainers: $init,
            containers: [{name: "app", image: $image, ports: $ports} + (if $probe == null then {} else {readinessProbe: {httpGet: $probe}} end)]},
     status: ({phase: $phase,
              initContainerStatuses: [$init[] | {name, imageID: .image}],
              containerStatuses: [{name: "app", imageID: $id,
                                   ready: (if $ready == "" then ($phase == "Running" and $id != "") else $ready == "true" end)}]})}'
}
# A native sidecar (an init container that keeps running) holding the application's probes.
sidecar() { # application probe path port
  jq -nc --arg p "$1" --argjson port "$2" '[{name: "istio-proxy", image: "docker.io/istio/proxyv2:1.0.0", restartPolicy: "Always",
    env: [{name: "ISTIO_KUBE_APP_PROBERS", value: ({"/app-health/app/readyz": {httpGet: {path: $p, port: $port, scheme: "HTTP"}, timeoutSeconds: 1}} | tojson)}]}]'
}
# The same sidecar over a TCP probe, as Istio stores it.
tcp_sidecar() { # port
  jq -nc --argjson port "$1" '[{name: "istio-proxy", image: "docker.io/istio/proxyv2:1.0.0", restartPolicy: "Always",
    env: [{name: "ISTIO_KUBE_APP_PROBERS", value: ({"/app-health/app/readyz": {tcpSocket: {port: $port}, timeoutSeconds: 1}} | tojson)}]}]'
}
rewritten='{"path":"/app-health/app/readyz","port":15020,"scheme":"HTTP"}'
body() { # zone pod port code path scheme body
  mkdir -p "$1/bodies"
  jq -n --argjson code "$4" --arg path "$5" --arg scheme "$6" --arg body "$7" '{code: $code, path: $path, scheme: $scheme, body: $body}' \
    >"$1/bodies/ztd.$2.$3"
}
zone() { # dir: an empty zone, UID uid-1
  mkdir -p "$1"
  printf uid-1 >"$1/uid"
  echo '{"items":[]}' >"$1/pods.json"
  echo '{"items":[]}' >"$1/workloads.json"
  echo '[]' >"$1/helm.json"
}
pods() { jq -s '{items: .}' >"$1/pods.json"; }
deployment() { # name replicas ready image
  jq -n --arg n "$1" --argjson want "$2" --argjson ready "$3" --arg image "$4" \
    '{kind: "Deployment", metadata: {namespace: "ztd", name: $n}, spec: {replicas: $want, template: {spec: {containers: [{name: "app", image: $image}]}}},
      status: {readyReplicas: $ready}}'
}

# A zone that passes: two rc.2 images where their releases pin them, behind native sidecars, one on a
# named port with a plain-text body; an rc.5 token-store on HTTPS /healthz behind a registry with a
# port; a finished Job on an unknown image; another project's pod and release.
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
  pod p-plain ztd-connector Running "$repo/connector@$D1" "$repo/connector@$D1" null
  pod p-other other-project Running "docker.io/library/nginx:1" "docker.io/library/nginx@$X" null
} | pods "$good"
body "$good" p-conn 8080 200 /readyz http '{"ready":true,"checks":{"database":"ok","openbao":true}}'
body "$good" p-part 8085 200 /health http 'OK'
body "$good" p-ts 8443 200 /healthz https '{"ready":true,"down":[]}'
daemonset() { # name desired ready image
  jq -n --arg n "$1" --argjson want "$2" --argjson ready "$3" --arg image "$4" \
    '{kind: "DaemonSet", metadata: {namespace: "ztd", name: $n}, spec: {template: {spec: {containers: [{name: "app", image: $image}]}}},
      status: {desiredNumberScheduled: $want, numberReady: $ready}}'
}
{
  deployment connector 1 1 "$repo/connector@$K1"
  deployment nginx 2 0 docker.io/library/nginx:1
  daemonset feed 3 3 "$repo/connector@$D1"
} | jq -s '{items: .}' >"$good/workloads.json"
jq -n '[{namespace: "ztd", name: "ztd-connector", chart: "connector-0.1.0-rc.5", status: "deployed", revision: 3},
        {namespace: "ztd", name: "ztd-token-store", chart: "token-store-0.1.0", status: "deployed", revision: "1"},
        {namespace: "other", name: "secret-project", chart: "nginx-1.2.3", status: "failed", revision: 1}]' >"$good/helm.json"

run() { # zone out args...: runs the check from $work, relative paths; sets rc and log
  local zone_dir=$1 out_dir=$2; shift 2
  log=$work/run-$((cases + 1)).log
  (cd "$work" && PATH="$work/bin:$PATH" FAKE="$zone_dir" FAKE_SERVE="$work/serve.py" FAKE_CERT="$work/tls.crt" FAKE_KEY="$work/tls.key" \
    KUBE_CONTEXT=stand-in EXPECTED_CLUSTER_UID=${UID_WANTED:-uid-1} PUBLIC_KEY=${KEY-cosign.pub} READYZ_TIMEOUT=5 \
    bash "$check" --out "$out_dir" "$@") >"$log" 2>&1
  rc=$?
}
known=(--known known/ --known-release rc2 --known-tag v9.9.9-rc.2)

# ---- a zone that passes -------------------------------------------------------------------------
run "$good" out-good --manifest rc5 --tag v9.9.9-rc.5 "${known[@]}"
o=$work/out-good
expect "a zone that passes: exit 0" [ "$rc" = 0 ]
expect "a zone that passes: the verdict says PASS with two known differences" has "$o/verdict.txt" "PASS: "
expect "  two KNOWN" has "$o/verdict.txt" "2 known difference(s)"
expect "an rc.2 image pinned for its own release is KNOWN" has "$o/cases.md" "KNOWN 2a ztd/p-conn/app: connector@aaaaaaaaaaaa is a known difference, pinned for release ztd-connector"
expect "a pin in a subdirectory counts" has "$o/cases.md" "KNOWN 2a ztd/p-part/app"
expect "the image name is taken after a registry with a port" has "$o/cases.md" "PASS  2a ztd/p-ts/app: token-store@333333333333 is the v9.9.9-rc.5 image"
expect "a finished pod is listed, not judged" has "$o/cases.md" "INFO  2a ztd/p-job/app (connector): pod Succeeded, not judged"
expect "  a failed one too" has "$o/cases.md" "INFO  2a ztd/p-failed/app (connector): pod Failed, not judged"
expect "a TCP probe behind the sidecar is the kubelet's verdict, not a failure" has "$o/cases.md" "PASS  3a ztd/p-gw/app: its readiness probe behind the sidecar is not HTTP; ready by the kubelet"
expect "no HTTP probe: the kubelet's verdict" has "$o/cases.md" "PASS  3a ztd/p-plain/app: no HTTP readiness probe; ready by the kubelet"
expect "a DaemonSet with every pod ready passes" has "$o/cases.md" "PASS  3b DaemonSet ztd/feed: 3/3 ready"
expect "the registry host stays out of the records" lacks "$o/images.tsv" "localhost:5000"
expect "native sidecar: the application's probe is read behind it" has "$o/cases.md" "PASS  3a ztd/p-conn/app: /readyz 200 (database ok, openbao true)"
expect "native sidecar, named port, /health, plain body" has "$o/cases.md" "PASS  3a ztd/p-part/app: /health 200"
expect "  the stand-in was asked /health" has "$good/bodies/ztd.p-part.8085.seen" "/health"
expect "an HTTPS probe is read over HTTPS on its path" has "$o/cases.md" "PASS  3a ztd/p-ts/app: /healthz 200"
expect "other images (nginx, the sidecar's) are counted" has "$o/cases.md" "INFO  2b 2 other image(s)"
expect "the releases of the reference charts are judged" has "$o/cases.md" "PASS  2c release ztd/ztd-token-store (token-store-0.1.0) deployed, revision 1; chart 0.1.0-rc.5 in the release"
expect "another project's release is counted, not named" has "$o/cases.md" "INFO  2c 1 release(s) of charts not in v9.9.9-rc.5"
expect "  nor named in any record" bash -c '! grep -rq secret-project "$1"' _ "$o"
expect "helm is asked for every status but uninstalled, past the default page" \
  bash -c 'for f in --deployed --failed --pending --superseded --uninstalling --max; do grep -qF -- "$f" "$1" || exit 1; done' _ "$good/helm.args"
expect "the workload of a demonstrator image is judged, another project's not" has "$o/cases.md" "PASS  3b Deployment ztd/connector: 1/1 ready"
expect "  (nginx not judged)" lacks "$o/cases.md" "ztd/nginx"
expect "the pod list stays out of the records" bash -c '[ ! -e "$1/pods.json" ] && [ ! -e "$1/helm.json" ] && ! grep -rq ISTIO_KUBE_APP_PROBERS "$1"' _ "$o"
expect "the records carry the marker" [ -f "$o/.zone-dependencies" ]
expect "environment.json names both releases, not local paths" \
  quiet jq -e '.release == "v9.9.9-rc.5" and .knownDifferences.release == "v9.9.9-rc.2" and .knownDifferences.values == "known" and (.clean | type) == "boolean" and .tools.helm != null' "$o/environment.json"
expect "  no absolute path in the records" bash -c '! grep -rqF "$2" "$1"' _ "$o" "$work"

# A second run into the same records replaces them.
echo stale >"$o/stale"
run "$good" out-good --manifest rc5 --tag v9.9.9-rc.5 "${known[@]}"
expect "a second run replaces the records of the first" bash -c '[ "$2" = 0 ] && [ ! -e "$1/stale" ] && [ -f "$1/verdict.txt" ]' _ "$o" "$rc"

# ---- a zone that fails --------------------------------------------------------------------------
badz=$work/bad
zone "$badz"
{
  pod q-conn ztd-other Running "$repo/connector@$K1" "$repo/connector@$K1" null
  pod q-ts ztd-token-store Running "$repo/token-store@$K3" "$repo/token-store@$K3" null
  pod q-pend ztd-participant Pending "$repo/participant@$D2" "" '{"path":"/readyz","port":8080}'
  pod q-down ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" '{"path":"/readyz","port":8080}'
  pod q-arr ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" '{"path":"/readyz","port":8080}'
  pod q-404 ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" '{"path":"/health","port":8080}'
  pod q-nosc ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" "$rewritten"
  pod q-gone ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" '{"path":"/readyz","port":8080}'
  pod q-drain ztd-participant Running "$repo/participant@$D2" "$repo/participant@$D2" '{"path":"/readyz","port":8080}'
  pod q-res ztd-resource Running "$repo/protected-resource@$KX" "$repo/protected-resource@$KX" null
  pod q-init ztd-token-store Running "$repo/token-store@$D3" "$repo/token-store@$D3" null "[{\"name\":\"migrate\",\"image\":\"$repo/token-store@$X\"}]"
  pod q-unready ztd-token-store Running "$repo/token-store@$D3" "$repo/token-store@$D3" null '[]' '[]' false
} | pods "$badz"
body "$badz" q-drain 8080 200 /readyz http '{"ready":true,"draining":true}'
body "$badz" q-down 8080 503 /readyz http '{"ready":false,"down":["postgres"],"checks":{"postgres":"unreachable"}}'
body "$badz" q-arr 8080 200 /readyz http '{"checks":["postgres"]}'
body "$badz" q-404 8080 200 /readyz http '{"ready":true}'
{
  deployment connector 2 1 "$repo/connector@$D1"
  daemonset feed 3 2 "$repo/connector@$D1"
} | jq -s '{items: .}' >"$badz/workloads.json"
jq -n '[{namespace: "ztd", name: "ztd-connector", chart: "connector-0.1.0-rc.5", status: "failed", revision: 2}]' >"$badz/helm.json"
run "$badz" out-bad --manifest rc5 --tag v9.9.9-rc.5 "${known[@]}"
o=$work/out-bad
expect "a zone that fails: exit 1" [ "$rc" = 1 ]
expect "  the verdict says FAIL" has "$o/verdict.txt" "FAIL: "
expect "an rc.2 image pinned for another release is not KNOWN" has "$o/cases.md" "FAIL  2a ztd/q-conn/app: connector@aaaaaaaaaaaa is neither the v9.9.9-rc.5 image nor a known difference (pinned for release ztd-connector; this pod's release: ztd-other)"
expect "a pin in a comment is no pin" has "$o/cases.md" "FAIL  2a ztd/q-ts/app: token-store@cccccccccccc is neither the v9.9.9-rc.5 image nor a known difference"
expect "  and its line names no pin" lacks "$o/cases.md" "token-store@cccccccccccc is neither the v9.9.9-rc.5 image nor a known difference ("
expect "a pending pod runs no image: FAIL in 2a" has "$o/cases.md" "FAIL  2a ztd/q-pend/app (participant): runs no image yet (pod Pending)"
expect "  and in 3a" has "$o/cases.md" "FAIL  3a ztd/q-pend/app: pod Pending, not running"
expect "a dependency down fails" has "$o/cases.md" "FAIL  3a ztd/q-down/app: /readyz 503 (ready false, down: postgres, postgres: unreachable)"
expect "checks it does not understand fail" has "$o/cases.md" 'FAIL  3a ztd/q-arr/app: /readyz 200 (checks not understood: ["postgres"])'
expect "the probe's own path is asked, and a 404 fails" has "$o/cases.md" "FAIL  3a ztd/q-404/app: /health 404"
expect "a sidecar probe with no application probe behind it fails" has "$o/cases.md" "FAIL  3a ztd/q-nosc/app: the probe is the sidecar's"
expect "a port-forward that does not start fails" has "$o/cases.md" "FAIL  3a ztd/q-gone/app: port-forward to 8080 did not start"
expect "a release not deployed fails" has "$o/cases.md" "FAIL  2c release ztd/ztd-connector (connector-0.1.0-rc.5) is failed, revision 2"
expect "a workload short of replicas fails" has "$o/cases.md" "FAIL  3b Deployment ztd/connector: 1/2 ready"
expect "  a DaemonSet too" has "$o/cases.md" "FAIL  3b DaemonSet ztd/feed: 2/3 ready"
expect "draining fails" has "$o/cases.md" "FAIL  3a ztd/q-drain/app: /readyz 200 (draining)"
expect "a pin for the right release that is no image of the known release is not KNOWN" has "$o/cases.md" "FAIL  2a ztd/q-res/app: protected-resource@dddddddddddd is neither the v9.9.9-rc.5 image nor a known difference (pinned for release ztd-resource, not an image of the known release; this pod's release: ztd-resource)"
expect "an init container runs a demonstrator image: judged" has "$o/cases.md" "FAIL  2a ztd/q-init/migrate: token-store@999999999999 is neither"
expect "not ready by the kubelet fails" has "$o/cases.md" "FAIL  3a ztd/q-unready/app: no HTTP readiness probe; not ready by the kubelet"
expect "kubectl's own words stay out of the records" lacks "$o/cases.md" "nothing listens"
run "$badz" out-bad-nokn --manifest rc5 --tag v9.9.9-rc.5
expect "without --known an rc.2 image fails" has "$work/out-bad-nokn/cases.md" "FAIL  2a ztd/q-conn/app: connector@aaaaaaaaaaaa is not the v9.9.9-rc.5 image"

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
run "$good" out-ktag --manifest rc5 --tag v9.9.9-rc.5 --known known --known-release rc2 --known-tag v9.9.9-rc.1
stopped "a known release other than --known-tag" out-ktag
manifest "$work/rc5-evil" v9.9.9-rc.5 '[]' docs/contracts/keys/evil.pub
KEY="" run "$good" out-key --manifest rc5-evil --tag v9.9.9-rc.5
stopped "a manifest naming a key that is not a release key" out-key
expect "  it says so" has "$log" "not one of the committed release keys"
KEY="" run "$good" out-interim --manifest rc5 --tag v9.9.9-rc.5
stopped "a manifest naming no key, verified against the interim key" out-interim
expect "  the interim key was the one tried" has "$log" "does not verify against docs/contracts/keys/interim-cosign.pub"
run "$good" out-args --manifest rc5 --tag v9.9.9-rc.5 --known known --known-release rc2
stopped "--known without --known-tag" out-args
run "$good" out-args2 --manifest rc5
stopped "no --tag" out-args2
cp -R "$good" "$work/down"; touch "$work/down/pods.down"
run "$work/down" out-down --manifest rc5 --tag v9.9.9-rc.5
stopped "the pods could not be listed" out-down
cp -R "$good" "$work/broken"; echo '{"items": [' >"$work/broken/workloads.json"
run "$work/broken" out-broken --manifest rc5 --tag v9.9.9-rc.5
stopped "an unexpected error half-way (a workload list that is not JSON)" out-broken
expect "  it says it stopped" has "$log" "stopped by an unexpected error"
cp -R "$good" "$work/norel"; jq '[.[] | select(.name == "secret-project")]' "$good/helm.json" >"$work/norel/helm.json"
run "$work/norel" out-norel --manifest rc5 --tag v9.9.9-rc.5 "${known[@]}"
expect "no release of the reference charts at all fails" bash -c '[ "$2" = 1 ] && grep -qF "FAIL  2c no Helm release of a chart of v9.9.9-rc.5" "$1/cases.md"' _ "$work/out-norel" "$rc"
mkdir -p "$work/norepo/scripts/verify-zone-dependencies"; cp "$check" "$work/norepo/scripts/verify-zone-dependencies/"
check_real=$check; check=$work/norepo/scripts/verify-zone-dependencies/check.sh
run "$good" out-norepo --manifest rc5 --tag v9.9.9-rc.5 "${known[@]}"
check=$check_real
stopped "a tree git cannot read (its commit unknown)" out-norepo
mkdir -p "$work/out-theirs"; echo keep >"$work/out-theirs/theirs"; echo PASS >"$work/out-theirs/verdict.txt"
run "$good" out-theirs --manifest rc5 --tag v9.9.9-rc.5
expect "an --out with someone else's files is refused (exit 2)" [ "$rc" = 2 ]
expect "  and left as it was" has "$work/out-theirs/theirs" keep

echo "$((cases - failures))/$cases cases passed"
exit "$failures"
