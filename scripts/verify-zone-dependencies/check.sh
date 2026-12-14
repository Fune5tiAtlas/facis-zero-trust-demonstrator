#!/usr/bin/env bash
# The dependency checks of a complete zone (docs/environments/zone-window.md, "the dependency checks of
# 15 December"): read-only, one zone per run. It changes nothing on the zone: it reads the cluster's
# identity, its pods, workloads and Helm releases, and each component's readiness endpoint, the last
# through `kubectl port-forward` to the pod (the API server's pod proxy does not return the bodies on
# the zones). A FAIL fails the script.
#
#   1 release     release-manifest.json of the reference release, verified with cosign and required
#                 to be the release named by --tag; with --known, the release the known differences
#                 come from, verified the same way against --known-tag. The key is the one the
#                 manifest names, which must be one of the committed release keys (the interim key
#                 when it names none), unless PUBLIC_KEY is set
#   2 images      (a) every container (init containers included) of every pod not finished whose
#                 image is one of the demonstrator's (its repository holds IMAGE_REPOSITORY_MATCH):
#                 the digest it runs (status imageID) is that of the image of the same name in the
#                 reference manifest (PASS); with --known, a digest that a values file under --known
#                 pins for that name, in a pod of the release that file installs (the file's name),
#                 and that is an image of the known release, is a known difference (KNOWN, not a
#                 failure); anything else FAILs, a container that runs no image yet included. Pods
#                 already finished (Succeeded, Failed) are listed, not judged. (b) other images are
#                 counted. (c) the Helm releases of the reference release's charts must be deployed,
#                 and there must be at least one; their chart version is listed, not judged (the
#                 zones are installed from the repository, whose charts carry their Chart.yaml
#                 versions); other releases are counted, not named
#   3 readiness   (a) every demonstrator container of a pod not finished: the pod runs, and when the
#                 container has an HTTP readiness probe, a GET of that probe's path, port and scheme
#                 answers 200 and its JSON body, when it is an object, says ready, names no
#                 dependency down and gives "ok" for every check; without one (no probe, or a TCP,
#                 gRPC or exec probe), the kubelet says it is ready. Where the Istio sidecar rewrote
#                 the probe (/app-health/<container>/readyz), the application's own probe is read
#                 from the sidecar's ISTIO_KUBE_APP_PROBERS (the sidecar is a container, or an init
#                 container with native sidecars). (b) every Deployment, StatefulSet and DaemonSet
#                 running a demonstrator image has all its desired replicas ready
#
# Records go to --out (default .dev/zone-dependencies-<context>, git-ignored), written only when the
# run completes: cases.md, verdict.txt, environment.json, images.tsv, releases.tsv, workloads.tsv,
# known.jsonl (with --known), readyz/<namespace>.<pod>.<container>.{http,body} and the marker
# .zone-dependencies. The pod and Helm lists the cases are read from stay in a temporary directory,
# removed at exit: they hold every pod's environment and other projects' releases. Images are
# recorded without their registry host, and kubectl's error text goes to the terminal only. An
# --out that is not empty is replaced only when it holds the marker of an earlier run; anything else
# is refused.
#
#   KUBE_CONTEXT=<context> EXPECTED_CLUSTER_UID=<uid> scripts/verify-zone-dependencies/check.sh \
#     --manifest DIR --tag TAG [--known VALUES_DIR --known-release DIR --known-tag TAG] [--out DIR]
#
#   --manifest DIR        release-manifest.json and release-manifest.json.sig of the reference
#                         release (gh release download <tag> -p 'release-manifest.json*' -D DIR)
#   --tag TAG             the reference release's tag (v0.1.0-rc.5): the manifest must say it
#   --known VALUES_DIR    the values files (*.yaml, one per release, named after it, subdirectories
#                         read too) whose image digests are known differences on this zone (zone A:
#                         deployment/helm/values/token-path/zone-a)
#   --known-release DIR   release-manifest.json(.sig) of the release those images come from
#   --known-tag TAG       that release's tag (v0.1.0-rc.2)
#   KUBE_CONTEXT          required: the context to read
#   EXPECTED_CLUSTER_UID  required: the UID of the cluster's kube-system namespace; nothing else is
#                         read from a cluster that answers another
#   PUBLIC_KEY            a key to verify both manifests with, in place of the one they name
#   IMAGE_REPOSITORY_MATCH  what marks a demonstrator image (default /facis-zero-trust-demonstrator/)
#   READYZ_TIMEOUT        seconds for each readiness read (default 10)
# Relative paths are taken from the directory the script is started in. Needs kubectl, helm, jq,
# curl, cosign and git. Exit 0: every case passed; 1: a case failed; 2: the checks did not run or did
# not complete, and nothing was written to --out.
set -Eeuo pipefail
here="$(pwd)"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

die() { echo "check: $*" >&2; exit 2; }
abs() { local p="$1"; while [ "${#p}" -gt 1 ] && [ "${p%/}" != "$p" ]; do p="${p%/}"; done
  case "$p" in /*) printf '%s' "$p" ;; *) printf '%s/%s' "$here" "$p" ;; esac; }
# A path as the records show it: from the repository root, or only its last part when outside it.
show() { case "$1" in "$root"/*) printf '%s' "${1#"$root"/}" ;; /*) printf '%s' "${1##*/}" ;; *) printf '%s' "$1" ;; esac; }
manifest_dir="" tag="" known_values="" known_release="" known_tag="" out=""
while [ $# -gt 0 ]; do
  case "$1" in
    --manifest | --tag | --known | --known-release | --known-tag | --out)
      [ $# -ge 2 ] && [ -n "$2" ] || die "$1 needs a value"
      case "$1" in
        --manifest) manifest_dir="$(abs "$2")" ;;
        --tag) tag="$2" ;;
        --known) known_values="$(abs "$2")" ;;
        --known-release) known_release="$(abs "$2")" ;;
        --known-tag) known_tag="$2" ;;
        --out) out="$(abs "$2")" ;;
      esac
      shift 2 ;;
    *) die "unknown argument $1" ;;
  esac
done
[ -n "${KUBE_CONTEXT:-}" ] || die "KUBE_CONTEXT is not set"
[ -n "$manifest_dir" ] && [ -n "$tag" ] || die "--manifest and --tag are required"
if [ -n "$known_values$known_release$known_tag" ]; then
  [ -n "$known_values" ] && [ -n "$known_release" ] && [ -n "$known_tag" ] \
    || die "--known, --known-release and --known-tag go together"
  [ -d "$known_values" ] || die "--known $known_values is not a directory"
fi
for tool in kubectl helm jq curl cosign git; do command -v "$tool" >/dev/null || die "$tool is not on PATH"; done
match="${IMAGE_REPOSITORY_MATCH:-/facis-zero-trust-demonstrator/}"
timeout="${READYZ_TIMEOUT:-10}"
[[ "$timeout" =~ ^[1-9][0-9]*$ ]] || die "READYZ_TIMEOUT must be a positive number of seconds"
public_key=""
[ -z "${PUBLIC_KEY:-}" ] || public_key="$(abs "$PUBLIC_KEY")"
cd "$root"
out="${out:-$root/.dev/zone-dependencies-$KUBE_CONTEXT}"
marker=".zone-dependencies"
out_ok() { [ ! -e "$out" ] || { [ -d "$out" ] && { [ -z "$(ls -A "$out")" ] || [ -f "$out/$marker" ]; }; }; }
out_ok || die "$out is not an empty directory and holds no $marker of an earlier run of this script: refused"

work="$(mktemp -d)"
rec="$work/rec"
mkdir -p "$rec/readyz"
pf=""
stop_pf() { [ -z "$pf" ] || { kill "$pf" 2>/dev/null || true; wait "$pf" 2>/dev/null || true; pf=""; }; }
cleanup() { stop_pf; rm -rf "$work"; }
trap cleanup EXIT
# Once, from the main shell: a failure inside $(...) reaches it as the failure of the line around it.
trap '[ "$BASH_SUBSHELL" -gt 0 ] || echo "check: stopped by an unexpected error at line $LINENO: nothing was written to $out" >&2; exit 2' ERR
k() { kubectl --context "$KUBE_CONTEXT" "$@"; }
sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }

fails=0
cases="$rec/cases.md"
: >"$cases"
result() { # status id text
  printf '%-5s %s %s\n' "$1" "$2" "$3" | tee -a "$cases"
  [ "$1" != FAIL ] || fails=$((fails + 1))
}
count() { awk -v s="$1 " 'index($0, s) == 1 { n++ } END { print n + 0 }' "$cases"; }

# The cluster first: nothing else is read from another one.
uid="$(k get namespace kube-system -o jsonpath='{.metadata.uid}')" || die "context $KUBE_CONTEXT: kube-system not readable"
[ -n "${EXPECTED_CLUSTER_UID:-}" ] || die "EXPECTED_CLUSTER_UID is not set: the cluster of $KUBE_CONTEXT answers $uid"
[ "$uid" = "$EXPECTED_CLUSTER_UID" ] || die "context $KUBE_CONTEXT is not the expected cluster (kube-system UID $uid): nothing else was read"
echo "context $KUBE_CONTEXT: kube-system UID $uid"

# 1 release
verify_manifest() { # dir tag id
  local dir="$1" want="$2" id="$3" key got
  [ -f "$dir/release-manifest.json" ] && [ -f "$dir/release-manifest.json.sig" ] \
    || { result FAIL "$id" "$(show "$dir") has no release-manifest.json and release-manifest.json.sig"; return 1; }
  jq -e 'type == "object"' "$dir/release-manifest.json" >/dev/null 2>&1 \
    || { result FAIL "$id" "release-manifest.json in $(show "$dir") is not a JSON object"; return 1; }
  if [ -n "$public_key" ]; then
    key="$public_key"
  else
    # The release workflow's own choice (deploy-ionos.yml): the interim key unless the manifest names
    # another of the committed release keys.
    key="$(jq -r '.publicKey // "docs/contracts/keys/interim-cosign.pub" | tostring' "$dir/release-manifest.json")"
    case "$key" in
      docs/contracts/keys/interim-cosign.pub | docs/contracts/keys/client-cosign.pub | docs/contracts/keys/openbao-transit-cosign.pub) ;;
      *) result FAIL "$id" "the manifest names the key '$key', not one of the committed release keys"; return 1 ;;
    esac
  fi
  [ -f "$key" ] || { result FAIL "$id" "the key $(show "$key") is not there"; return 1; }
  if ! cosign verify-blob --key "$key" --signature "$dir/release-manifest.json.sig" \
      --insecure-ignore-tlog=true "$dir/release-manifest.json" >/dev/null 2>"$work/cosign.err"; then
    result FAIL "$id" "release-manifest.json in $(show "$dir") does not verify against $(show "$key") ($(tail -1 "$work/cosign.err" | cut -c1-160))"
    return 1
  fi
  got="$(jq -r '.tag // "" | tostring' "$dir/release-manifest.json")"
  [ "$got" = "$want" ] || { result FAIL "$id" "the manifest verifies against $(show "$key"), but it is that of '${got:-no tag}', not $want"; return 1; }
  jq -e '(.images | type) == "array" and (.charts | type) == "array" and
         all(.images[], .charts[]; type == "object" and (.name | type) == "string")' "$dir/release-manifest.json" >/dev/null \
    || { result FAIL "$id" "the manifest of $want has no images and charts lists of named entries"; return 1; }
  result PASS "$id" "release-manifest.json of $want verified against $(show "$key")"
}
verify_manifest "$manifest_dir" "$tag" 1a || die "the reference manifest was not accepted: nothing judged"
if [ -n "$known_values" ]; then
  verify_manifest "$known_release" "$known_tag" 1b || die "the known release's manifest was not accepted: nothing judged"
  # Each values file's pins (image: {repository: ..., digest: "sha256:..."}, comments left out), with
  # the release the file installs: its name.
  : >"$work/pins.txt"
  while IFS= read -r -d '' f; do
    sed -E 's/#.*$//' "$f" | { grep -oE 'repository: *[^,}]+, *digest: *"?sha256:[0-9a-f]{64}' || true; } \
      | sed -E 's/repository: *([^,}]+), *digest: *"?(sha256:[0-9a-f]{64})/\1 \2/' \
      | while read -r repository digest; do printf '%s %s %s\n' "$(basename "$f" .yaml)" "$repository" "$digest"; done >>"$work/pins.txt"
  done < <(find "$known_values" -name '*.yaml' -type f -print0)
  [ -s "$work/pins.txt" ] || die "--known $(show "$known_values") pins no image digest"
  sort -u "$work/pins.txt" | jq -R 'split(" ") | {release: .[0], name: (.[1] | split("/") | last), digest: .[2]}' \
    | jq -c --slurpfile rel "$known_release/release-manifest.json" \
        '. as $k | . + {inKnownRelease: any($rel[0].images[]; .name == $k.name and .digest == $k.digest)}' >"$rec/known.jsonl"
fi

# 2 images
k get pods -A -o json >"$work/pods.json" || die "the pods could not be listed"
# One line per demonstrator container; "-" for a value that is not there, so that no field is empty.
jq -r --arg match "$match" '
  .items[] | .metadata as $m | .status as $s |
  ((.spec.initContainers // []) | map(. + {init: true})) + .spec.containers | .[] |
  select(.image | contains($match)) | . as $c |
  ([($s.initContainerStatuses // []) + ($s.containerStatuses // []) | .[] | select(.name == $c.name) | .imageID // ""][0] // "") as $id |
  [$m.namespace, $m.name, $c.name, ($c.init // false | tostring), $c.image,
   (($id | capture("(?<d>sha256:[0-9a-f]{64})").d) // "-"), ($s.phase // "Unknown"),
   (($m.labels // {})["app.kubernetes.io/instance"] // "-")] | @tsv' \
  "$work/pods.json" | sort -u >"$work/containers.tsv"
printf 'namespace\tpod\tcontainer\tinit\timage (no registry)\tdigest\tphase\trelease\tverdict\n' >"$rec/images.tsv"
[ -s "$work/containers.tsv" ] || result FAIL 2a "no container runs a demonstrator image (repository matching $match)"
while IFS=$'\t' read -r ns pod container init image digest phase instance; do
  # registry[:port]/path/name[:tag][@digest] -> name
  name="${image%%@*}"; name="${name##*/}"; name="${name%%:*}"
  where="$ns/$pod/$container"
  if [ "$phase" = Succeeded ] || [ "$phase" = Failed ]; then
    verdict=INFO; result INFO 2a "$where ($name): pod $phase, not judged"
  elif [ "$digest" = - ]; then
    verdict=FAIL; result FAIL 2a "$where ($name): runs no image yet (pod $phase)"
  elif jq -e --arg n "$name" --arg d "$digest" 'any(.images[]; .name == $n and .digest == $d)' "$manifest_dir/release-manifest.json" >/dev/null; then
    verdict=PASS; result PASS 2a "$where: $name@${digest:7:12} is the $tag image"
  elif [ -n "$known_values" ] && jq -e -s --arg n "$name" --arg d "$digest" --arg r "$instance" \
      'any(.[]; .name == $n and .digest == $d and .release == $r and .inKnownRelease)' "$rec/known.jsonl" >/dev/null; then
    verdict=KNOWN; result KNOWN 2a "$where: $name@${digest:7:12} is a known difference, pinned for release $instance in $(show "$known_values") and an image of $known_tag"
  else
    if [ -z "$known_values" ]; then
      why="is not the $tag image"
    else
      why="is neither the $tag image nor a known difference"
      pinned="$(jq -r -s --arg n "$name" --arg d "$digest" '[.[] | select(.name == $n and .digest == $d) |
        "pinned for release \(.release)\(if .inKnownRelease then "" else ", not an image of the known release" end)"] | join("; ")' "$rec/known.jsonl")"
      [ -z "$pinned" ] || why="$why ($pinned; this pod's release: $instance)"
    fi
    verdict=FAIL; result FAIL 2a "$where: $name@${digest:7:12} $why"
  fi
  # The image without its registry host, which may be a private one.
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$ns" "$pod" "$container" "$init" "${image#*/}" "$digest" "$phase" "$instance" "$verdict" >>"$rec/images.tsv"
done <"$work/containers.tsv"
others="$(jq -r --arg match "$match" '[.items[] | (.spec.initContainers // [])[], .spec.containers[] | .image | select(contains($match) | not)] | unique | length' "$work/pods.json")"
result INFO 2b "$others other image(s) run on the zone, not judged"

# Every status but uninstalled (Helm 4 lists them all by default, Helm 3 only deployed and failed);
# --max 0 is the server's default page, not everything.
helm --kube-context "$KUBE_CONTEXT" list -A --deployed --failed --pending --superseded --uninstalling \
  --max 100000 -o json >"$work/helm.json" || die "the Helm releases could not be listed"
jq -r '.[] | [.namespace, .name, .chart, .status, (.revision | tostring)] | @tsv' "$work/helm.json" >"$work/releases.in"
printf 'namespace\trelease\tchart\tstatus\trevision\tin %s\n' "$tag" >"$rec/releases.tsv"
other_releases=0 judged_releases=0
while IFS=$'\t' read -r ns rel chart status revision; do
  # chart is <name>-<version>; a version with a pre-release part (0.1.0-rc.5) holds a dash too.
  cname="${chart%-*}" cver="${chart##*-}"
  if [[ "$chart" =~ ^(.+)-([0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?)$ ]]; then
    cname="${BASH_REMATCH[1]}" cver="${BASH_REMATCH[2]}"
  fi
  if ! jq -e --arg n "$cname" 'any(.charts[]; .name == $n)' "$manifest_dir/release-manifest.json" >/dev/null; then
    other_releases=$((other_releases + 1))
    continue
  fi
  judged_releases=$((judged_releases + 1))
  inrel="$(jq -r --arg n "$cname" --arg v "$cver" '[.charts[] | select(.name == $n)] |
    if any(.[]; .version == $v) then "same version" else "chart \(.[0].version) in the release" end' "$manifest_dir/release-manifest.json")"
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$ns" "$rel" "$chart" "$status" "$revision" "$inrel" >>"$rec/releases.tsv"
  if [ "$status" = deployed ]; then result PASS 2c "release $ns/$rel ($chart) deployed, revision $revision; $inrel"
  else result FAIL 2c "release $ns/$rel ($chart) is $status, revision $revision"; fi
done <"$work/releases.in"
[ "$judged_releases" -gt 0 ] || result FAIL 2c "no Helm release of a chart of $tag"
result INFO 2c "$other_releases release(s) of charts not in $tag, not judged"

# 3 readiness
port_of() { # pod json, container, port (number or name): the port as a number
  jq -r --arg c "$2" --arg p "$3" '.spec.containers[] | select(.name == $c) |
    if ($p | test("^[0-9]+$")) then $p else ([.ports[]? | select(.name == $p) | .containerPort][0] // empty) end' <<<"$1"
}
# A container whose readiness is not read over HTTP: the kubelet's own verdict.
kubelet_ready() { # why
  local ready
  ready="$(jq -r --arg c "$container" '[.status.containerStatuses[]? | select(.name == $c) | .ready][0] // false' <<<"$podjson")"
  if [ "$ready" = true ]; then result PASS 3a "$ns/$pod/$container: $1; ready by the kubelet"
  else result FAIL 3a "$ns/$pod/$container: $1; not ready by the kubelet"; fi
}
while IFS=$'\t' read -r ns pod container init image digest phase instance; do
  [ "$init" = false ] || continue
  case "$phase" in
    Succeeded | Failed) continue ;;
    Running) ;;
    *) result FAIL 3a "$ns/$pod/$container: pod $phase, not running"; continue ;;
  esac
  podjson="$(jq --arg ns "$ns" --arg p "$pod" '.items[] | select(.metadata.namespace == $ns and .metadata.name == $p)' "$work/pods.json")"
  probe="$(jq -c --arg c "$container" '.spec.containers[] | select(.name == $c) | .readinessProbe.httpGet // empty' <<<"$podjson")"
  if [ -z "$probe" ]; then kubelet_ready "no HTTP readiness probe"; continue; fi
  # The Istio sidecar rewrites the probe to its own port (/app-health/<container>/readyz) and keeps
  # the application's probe in its ISTIO_KUBE_APP_PROBERS. With native sidecars (the zones' istiod
  # sets ENABLE_NATIVE_SIDECARS) istio-proxy is an init container.
  how=""
  if [[ "$(jq -r '.path // ""' <<<"$probe")" == /app-health/* ]]; then
    how=", the application's probe behind the sidecar's"
    prober="$(jq -c --arg k "$(jq -r .path <<<"$probe")" '[((.spec.initContainers // []) + .spec.containers)[] |
      select(.name == "istio-proxy") | .env[]? | select(.name == "ISTIO_KUBE_APP_PROBERS") | .value][0] // "{}" |
      (try fromjson catch {}) | if type == "object" then .[$k] // empty else empty end' <<<"$podjson")"
    [ -n "$prober" ] || { result FAIL 3a "$ns/$pod/$container: the probe is the sidecar's and the application's probe is not in ISTIO_KUBE_APP_PROBERS"; continue; }
    # The sidecar also takes over TCP and gRPC probes: those are not HTTP reads.
    probe="$(jq -c 'if type == "object" then .httpGet // empty else empty end' <<<"$prober")"
    if [ -z "$probe" ]; then kubelet_ready "its readiness probe behind the sidecar is not HTTP"; continue; fi
  fi
  port="$(port_of "$podjson" "$container" "$(jq -r '.port | tostring' <<<"$probe")")"
  path="$(jq -r '.path // "/"' <<<"$probe")"
  scheme="$(jq -r '.scheme // "HTTP"' <<<"$probe" | tr '[:upper:]' '[:lower:]')"
  [[ "$port" =~ ^[0-9]+$ ]] || { result FAIL 3a "$ns/$pod/$container: the readiness probe's port does not resolve"; continue; }
  [ "$scheme" = http ] || [ "$scheme" = https ] || { result FAIL 3a "$ns/$pod/$container: the readiness probe's scheme $scheme is neither HTTP nor HTTPS"; continue; }
  file="$rec/readyz/$ns.$pod.$container"
  pf_log="$work/pf.log"
  # kubectl itself in the background (not through k), so that $! is the process to stop.
  kubectl --context "$KUBE_CONTEXT" -n "$ns" port-forward "pod/$pod" ":$port" >"$pf_log" 2>&1 &
  pf=$!
  local_port=""
  for _ in $(seq 1 50); do
    local_port="$(sed -nE 's/^Forwarding from 127\.0\.0\.1:([0-9]+) .*/\1/p' "$pf_log" | head -1)"
    [ -z "$local_port" ] || break
    kill -0 "$pf" 2>/dev/null || break
    sleep 0.2
  done
  if [ -z "$local_port" ]; then
    stop_pf
    # kubectl's words may name the API server or a kubeconfig: on the terminal, not in the records.
    echo "check: port-forward to $ns/$pod:$port: $(tr '\n' ' ' <"$pf_log" | cut -c1-300)" >&2
    result FAIL 3a "$ns/$pod/$container: port-forward to $port did not start"
    continue
  fi
  # Read as the kubelet reads it: an HTTPS probe's certificate is not verified (-k).
  code="$(curl -gsS -k -m "$timeout" -o "$file.body" -w '%{http_code}' "$scheme://127.0.0.1:$local_port$path" 2>"$file.http")" || code="${code:-000}"
  stop_pf
  echo "GET $scheme $path on port $port (the readiness probe$how): $code" >>"$file.http"
  problems="" checks=""
  if jq -e 'type == "object"' "$file.body" >/dev/null 2>&1; then
    problems="$(jq -r '[ (if .ready == false then "ready false" else empty end),
                         (if .draining == true then "draining" else empty end),
                         (.down // [] | if type == "array" then .[] | "down: \(if type == "string" then . else tojson end)"
                                        elif . == "" then empty else "down: \(tojson)" end),
                         (.checks // {} | if type == "object" then to_entries[] | select(.value != "ok" and .value != true) |
                                            "\(.key): \(.value | if type == "string" then . else tojson end)"
                                          else "checks not understood: \(tojson)" end)
                       ] | join(", ")' "$file.body")"
    checks="$(jq -r '.checks // {} | if type == "object" and length > 0 then " (" + (to_entries | map("\(.key) \(.value)") | join(", ")) + ")" else "" end' "$file.body")"
  fi
  if [ "$code" = 200 ] && [ -z "$problems" ]; then
    result PASS 3a "$ns/$pod/$container: $path 200$checks"
  else
    result FAIL 3a "$ns/$pod/$container: $path $code${problems:+ ($problems)}"
  fi
done <"$work/containers.tsv"

k get deployments,statefulsets,daemonsets -A -o json >"$work/workloads.json" || die "the workloads could not be listed"
jq -r --arg match "$match" '.items[] |
  select(any(((.spec.template.spec.initContainers // []) + .spec.template.spec.containers)[]; .image | contains($match))) |
  [.kind, .metadata.namespace, .metadata.name,
   (if .kind == "DaemonSet" then .status.desiredNumberScheduled // 0 else .spec.replicas // 1 end | tostring),
   (if .kind == "DaemonSet" then .status.numberReady // 0 else .status.readyReplicas // 0 end | tostring)] | @tsv' "$work/workloads.json" >"$work/workloads.in"
printf 'kind\tnamespace\tname\tdesired\tready\n' >"$rec/workloads.tsv"
while IFS=$'\t' read -r kind ns name desired ready; do
  printf '%s\t%s\t%s\t%s\t%s\n' "$kind" "$ns" "$name" "$desired" "$ready" >>"$rec/workloads.tsv"
  if [ "$desired" -eq 0 ]; then result INFO 3b "$kind $ns/$name: scaled to 0, not judged"
  elif [ "$ready" -ge "$desired" ]; then result PASS 3b "$kind $ns/$name: $ready/$desired ready"
  else result FAIL 3b "$kind $ns/$name: $ready/$desired ready"; fi
done <"$work/workloads.in"

changes="$(git status --porcelain --untracked-files=no)" || die "git status failed in $root"
clean=true
[ -z "$changes" ] || clean=false
commit="$(git rev-parse HEAD)" || die "git rev-parse failed in $root"
v_kubectl="$(kubectl version --client -o json | jq -r .clientVersion.gitVersion)" || die "kubectl version failed"
v_helm="$(helm version --short)" || die "helm version failed"
v_cosign="$(cosign version 2>/dev/null | awk '/^GitVersion:/ { print $2 }')" || die "cosign version failed"
v_jq="$(jq --version)" || die "jq --version failed"
v_curl="$(curl --version | awk 'NR == 1 { print $2 }')" || die "curl --version failed"
known_json=null
if [ -n "$known_values" ]; then
  known_sha="$(sha256 "$known_release/release-manifest.json")" || die "the known manifest could not be hashed"
  known_json="$(jq -n --arg values "$(show "$known_values")" --arg tag "$known_tag" --arg sha "$known_sha" \
    '{values: $values, release: $tag, manifestSha256: $sha}')"
fi
manifest_sha="$(sha256 "$manifest_dir/release-manifest.json")" || die "the manifest could not be hashed"
at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
jq -n --arg context "$KUBE_CONTEXT" --arg uid "$uid" --arg tag "$tag" \
  --arg manifest "$manifest_sha" --argjson known "$known_json" \
  --arg commit "$commit" --argjson clean "$clean" --arg at "$at" \
  --arg kubectl "$v_kubectl" --arg helm "$v_helm" --arg cosign "$v_cosign" --arg jq "$v_jq" --arg curl "$v_curl" \
  '{context: $context, clusterUid: $uid, release: $tag, manifestSha256: $manifest, knownDifferences: $known,
    commit: $commit, clean: $clean, at: $at, tools: {kubectl: $kubectl, helm: $helm, cosign: $cosign, jq: $jq, curl: $curl}}' \
  >"$rec/environment.json"
if [ "$fails" -eq 0 ]; then
  verdict="PASS: $(count PASS) pass, $(count KNOWN) known difference(s), 0 fail"
else
  verdict="FAIL: $fails fail, $(count PASS) pass, $(count KNOWN) known difference(s)"
fi
echo "$verdict" >"$rec/verdict.txt"
echo "scripts/verify-zone-dependencies/check.sh" >"$rec/$marker"

# The run is complete: its records replace those of the earlier run.
out_ok || die "$out changed during the run and holds no $marker: the records were not written"
mkdir -p "$out"
find "$out" -mindepth 1 -delete
cp -R "$rec/." "$out/"
echo "$verdict"
[ "$fails" -eq 0 ] || exit 1
