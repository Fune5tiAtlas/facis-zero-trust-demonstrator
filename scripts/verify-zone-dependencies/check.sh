#!/usr/bin/env bash
# The dependency checks of a complete zone (docs/environments/zone-window.md, "the dependency checks of
# 15 December"): read-only, one zone per run. It changes nothing on the zone: it reads the cluster's
# identity, its pods, its Helm releases and each component's /readyz, the last through
# `kubectl port-forward` to the pod (the API server's pod proxy does not return the bodies on the
# zones). Three case groups; a FAIL fails the script.
#
#   1 release     release-manifest.json of the reference release, verified with cosign against the
#                 public key it names (the interim key by default); with --known, the release the
#                 known differences come from, verified the same way
#   2 images      every container of every pod (init containers included) whose image is one of the
#                 demonstrator's (its repository holds IMAGE_REPOSITORY_MATCH): the digest it runs
#                 (status imageID, else the digest in its image reference) is that of the image of
#                 the same name in the reference manifest (PASS); with --known, a digest the zone's
#                 values pin for that name, present in the verified known release, is a known
#                 difference (KNOWN, not a failure); anything else FAILs. Other images are listed,
#                 not judged. The Helm releases are listed with their chart, version and status; a
#                 release not deployed FAILs, a chart version other than the manifest's is listed,
#                 not judged (the zones are installed from the repository, whose charts carry their
#                 Chart.yaml versions)
#   3 readiness   every running demonstrator container with an HTTP readiness probe: GET /readyz on
#                 the probe's port answers 200, and its JSON body, when it has one, says ready, names
#                 no dependency down and gives "ok" for every check. Where the Istio sidecar rewrote
#                 the probe to its own port (/app-health/<container>/readyz), the application's probe
#                 is read from the sidecar's ISTIO_KUBE_APP_PROBERS and that port is asked
#
# Records go to --out (default .dev/zone-dependencies-<context>, git-ignored): cases.md, verdict.txt,
# environment.json, images.tsv, releases.tsv, readyz/<namespace>.<pod>.<container>.{http,json}, and
# pods.json and helm.json as read. pods.json holds every pod's spec, environment values included: it
# stays local and is never copied into the repository.
# --out is emptied first; a directory that is not empty and holds no verdict.txt is refused.
#
#   KUBE_CONTEXT=<context> EXPECTED_CLUSTER_UID=<uid> scripts/verify-zone-dependencies/check.sh \
#     --manifest DIR [--known VALUES_DIR --known-release DIR] [--out DIR]
#
#   --manifest DIR        release-manifest.json and release-manifest.json.sig of the reference
#                         release (gh release download <tag> -p 'release-manifest.json*' -D DIR)
#   --known VALUES_DIR    the values files whose image digests are known differences on this zone
#                         (zone A: deployment/helm/values/token-path/zone-a, with revocation-route/
#                         once the switch is installed); needs --known-release
#   --known-release DIR   release-manifest.json(.sig) of the release those images come from
#   KUBE_CONTEXT          required: the context to read
#   EXPECTED_CLUSTER_UID  required: the UID of the cluster's kube-system namespace; nothing else is
#                         read from a cluster that answers another
#   PUBLIC_KEY            the key the manifests are verified with (default: the one the manifest
#                         names, from this checkout)
#   IMAGE_REPOSITORY_MATCH  what marks a demonstrator image (default /facis-zero-trust-demonstrator/)
#   READYZ_TIMEOUT        seconds for each /readyz read (default 10)
#   Needs kubectl, jq, curl, cosign and, for the releases, helm.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

die() { echo "check: $*" >&2; exit 2; }
manifest_dir="" known_values="" known_release="" out=""
while [ $# -gt 0 ]; do
  case "$1" in
    --manifest) manifest_dir="${2:?--manifest needs a directory}"; shift 2 ;;
    --known) known_values="${2:?--known needs a directory}"; shift 2 ;;
    --known-release) known_release="${2:?--known-release needs a directory}"; shift 2 ;;
    --out) out="${2:?--out needs a directory}"; shift 2 ;;
    *) die "unknown argument $1" ;;
  esac
done
[ -n "${KUBE_CONTEXT:-}" ] || die "KUBE_CONTEXT is not set"
[ -n "$manifest_dir" ] || die "--manifest is required"
[ -z "$known_values" ] || [ -n "$known_release" ] || die "--known needs --known-release"
[ -n "$known_values" ] || [ -z "$known_release" ] || die "--known-release needs --known"
for tool in kubectl jq curl cosign helm; do command -v "$tool" >/dev/null || die "$tool is not on PATH"; done
match="${IMAGE_REPOSITORY_MATCH:-/facis-zero-trust-demonstrator/}"
timeout="${READYZ_TIMEOUT:-10}"
[[ "$timeout" =~ ^[1-9][0-9]*$ ]] || die "READYZ_TIMEOUT must be a positive number of seconds"
out="${out:-.dev/zone-dependencies-$KUBE_CONTEXT}"
if [ -d "$out" ] && [ -n "$(ls -A "$out")" ]; then
  [ -f "$out/verdict.txt" ] || die "$out is not empty and holds no verdict.txt of an earlier run: refused"
  find "$out" -mindepth 1 -delete
fi
mkdir -p "$out/readyz"
k() { kubectl --context "$KUBE_CONTEXT" "$@"; }
sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }

fails=0
cases="$out/cases.md"
: >"$cases"
result() { # status id text
  printf '%-5s %s %s\n' "$1" "$2" "$3" | tee -a "$cases"
  [ "$1" != FAIL ] || fails=$((fails + 1))
}

# The cluster first: nothing else is read from another one.
uid="$(k get namespace kube-system -o jsonpath='{.metadata.uid}')" || die "context $KUBE_CONTEXT: kube-system not readable"
[ -n "${EXPECTED_CLUSTER_UID:-}" ] || die "EXPECTED_CLUSTER_UID is not set: the cluster of $KUBE_CONTEXT answers $uid"
[ "$uid" = "$EXPECTED_CLUSTER_UID" ] || die "context $KUBE_CONTEXT is not the expected cluster (kube-system UID $uid): nothing else was read"
echo "context $KUBE_CONTEXT: kube-system UID $uid"

# 1 release
verify_manifest() { # dir id
  local dir="$1" key
  [ -f "$dir/release-manifest.json" ] && [ -f "$dir/release-manifest.json.sig" ] \
    || { result FAIL "$2" "$dir has no release-manifest.json and release-manifest.json.sig"; return 1; }
  key="${PUBLIC_KEY:-$(jq -r '.publicKey // empty' "$dir/release-manifest.json")}"
  [ -n "$key" ] && [ -f "$key" ] || { result FAIL "$2" "the manifest's public key '$key' is not in this checkout"; return 1; }
  if cosign verify-blob --key "$key" --signature "$dir/release-manifest.json.sig" \
      --insecure-ignore-tlog=true "$dir/release-manifest.json" >/dev/null 2>&1; then
    result PASS "$2" "release-manifest.json of $(jq -r .version "$dir/release-manifest.json") verified against $key"
  else
    result FAIL "$2" "release-manifest.json in $dir does not verify against $key"; return 1
  fi
}
verify_manifest "$manifest_dir" 1a || die "the reference manifest did not verify: nothing judged"
version="$(jq -r .version "$manifest_dir/release-manifest.json")"
known_json='[]'
if [ -n "$known_values" ]; then
  verify_manifest "$known_release" 1b || die "the known release's manifest did not verify: nothing judged"
  # name + digest of every image the values pin (image: {repository: ..., digest: "sha256:..."}).
  known_json="$(grep -rhoE 'repository: *[^,}]+, *digest: *"?sha256:[0-9a-f]{64}' "$known_values" \
    | sed -E 's/repository: *([^,}]+), *digest: *"?(sha256:[0-9a-f]{64})/\1 \2/' | sort -u \
    | jq -R 'split(" ") | {name: (.[0] | split("/") | last), digest: .[1]}' | jq -s .)"
  [ "$known_json" != '[]' ] || die "--known $known_values pins no image digest"
  echo "$known_json" | jq -c --slurpfile rel "$known_release/release-manifest.json" '.[] |
      . as $k | {name, digest, inKnownRelease: ([$rel[0].images[] | select(.name == $k.name and .digest == $k.digest)] | length > 0)}' \
    >"$out/known.jsonl"
fi

# 2 images
k get pods -A -o json >"$out/pods.json"
jq -r --arg match "$match" '
  .items[] | .metadata as $m | .status as $s |
  ((.spec.initContainers // []) | map(. + {init: true})) + .spec.containers | .[] |
  select(.image | contains($match)) | . as $c |
  ((($s.initContainerStatuses // []) + ($s.containerStatuses // []))[] | select(.name == $c.name) | .imageID) // "" | . as $id |
  [$m.namespace, $m.name, $c.name, ($c.init // false | tostring), $c.image,
   (($id | capture("(?<d>sha256:[0-9a-f]{64})").d) // ($c.image | capture("(?<d>sha256:[0-9a-f]{64})").d) // "")] | @tsv' \
  "$out/pods.json" | sort -u >"$out/containers.tsv"
printf 'namespace\tpod\tcontainer\tinit\timage\tdigest\tverdict\n' >"$out/images.tsv"
[ -s "$out/containers.tsv" ] || result FAIL 2a "no container runs a demonstrator image (repository matching $match)"
while IFS=$'\t' read -r ns pod container init image digest; do
  name="${image%%@*}"; name="${name%%:*}"; name="${name##*/}"
  where="$ns/$pod/$container"
  if [ -z "$digest" ]; then
    verdict=FAIL; result FAIL 2a "$where ($name): no digest known for the running image"
  elif jq -e --arg n "$name" --arg d "$digest" 'any(.images[]; .name == $n and .digest == $d)' "$manifest_dir/release-manifest.json" >/dev/null; then
    verdict=PASS; result PASS 2a "$where: $name@${digest:7:12} is the $version image"
  elif [ -f "$out/known.jsonl" ] && jq -e -s --arg n "$name" --arg d "$digest" 'any(.[]; .name == $n and .digest == $d and .inKnownRelease)' "$out/known.jsonl" >/dev/null; then
    verdict=KNOWN; result KNOWN 2a "$where: $name@${digest:7:12} is a known difference, pinned in $known_values and in $(jq -r .version "$known_release/release-manifest.json")"
  else
    why=""
    if [ -f "$out/known.jsonl" ] && jq -e -s --arg n "$name" --arg d "$digest" 'any(.[]; .name == $n and .digest == $d)' "$out/known.jsonl" >/dev/null; then
      why=" (pinned in $known_values, but not an image of $(jq -r .version "$known_release/release-manifest.json"))"
    fi
    verdict=FAIL; result FAIL 2a "$where: $name@${digest:7:12} $(if [ -z "$known_values" ]; then echo "is not the $version image"; else echo "is neither the $version image nor a known difference"; fi)$why"
  fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$ns" "$pod" "$container" "$init" "$image" "$digest" "$verdict" >>"$out/images.tsv"
done <"$out/containers.tsv"
others="$(jq -r --arg match "$match" '[.items[] | .spec.containers[], (.spec.initContainers // [])[] | .image | select(contains($match) | not)] | unique | length' "$out/pods.json")"
result INFO 2b "$others other image(s) run on the zone, not judged (pods.json)"

helm --kube-context "$KUBE_CONTEXT" list -A -o json >"$out/helm.json"
printf 'namespace\trelease\tchart\tstatus\trevision\tin %s\n' "$version" >"$out/releases.tsv"
while IFS=$'\t' read -r ns rel chart status revision; do
  cname="${chart%-*}" cver="${chart##*-}"
  # chart is <name>-<version>; versions with a pre-release part (0.1.0-rc.5) hold a dash too.
  if [[ "$chart" =~ ^(.+)-([0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?)$ ]]; then cname="${BASH_REMATCH[1]}" cver="${BASH_REMATCH[2]}"; fi
  inrel="$(jq -r --arg n "$cname" --arg v "$cver" '[.charts[] | select(.name == $n)] | if length == 0 then "no chart of that name" elif any(.[]; .version == $v) then "same version" else "chart \(.[0].version) in the release" end' "$manifest_dir/release-manifest.json")"
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$ns" "$rel" "$chart" "$status" "$revision" "$inrel" >>"$out/releases.tsv"
  if [ "$status" = deployed ]; then result PASS 2c "release $ns/$rel ($chart) deployed, revision $revision; $inrel"
  else result FAIL 2c "release $ns/$rel ($chart) is $status, revision $revision"; fi
done < <(jq -r '.[] | [.namespace, .name, .chart, .status, .revision] | @tsv' "$out/helm.json")

# 3 readiness
port_of() { # pod json, container, port (number or name): the port as a number
  jq -r --arg c "$2" --arg p "$3" '.spec.containers[] | select(.name == $c) |
    if ($p | test("^[0-9]+$")) then $p else ([.ports[]? | select(.name == $p) | .containerPort][0] // empty) end' <<<"$1"
}
while IFS=$'\t' read -r ns pod container init image digest; do
  [ "$init" = false ] || continue
  podjson="$(jq --arg ns "$ns" --arg p "$pod" '.items[] | select(.metadata.namespace == $ns and .metadata.name == $p)' "$out/pods.json")"
  [ "$(jq -r '.status.phase' <<<"$podjson")" = Running ] || { result INFO 3a "$ns/$pod/$container: pod not Running, not read"; continue; }
  probe="$(jq -c --arg c "$container" '.spec.containers[] | select(.name == $c) | .readinessProbe.httpGet // empty' <<<"$podjson")"
  [ -n "$probe" ] || { result INFO 3a "$ns/$pod/$container: no HTTP readiness probe, not read"; continue; }
  # An Istio sidecar rewrites the probe to its own port (/app-health/<container>/readyz) and keeps the
  # application's probe in its ISTIO_KUBE_APP_PROBERS variable: read the application's port.
  if [[ "$(jq -r .path <<<"$probe")" == /app-health/* ]]; then
    probe="$(jq -c --arg k "$(jq -r .path <<<"$probe")" '[.spec.containers[] | select(.name == "istio-proxy") | .env[]? |
      select(.name == "ISTIO_KUBE_APP_PROBERS") | .value][0] // "{}" | fromjson | .[$k].httpGet // empty' <<<"$podjson")"
    [ -n "$probe" ] || { result FAIL 3a "$ns/$pod/$container: the probe is the sidecar's and the application's probe is not in ISTIO_KUBE_APP_PROBERS"; continue; }
  fi
  port="$(port_of "$podjson" "$container" "$(jq -r '.port | tostring' <<<"$probe")")"
  probe="$(jq -r .path <<<"$probe")"
  [[ "$port" =~ ^[0-9]+$ ]] || { result FAIL 3a "$ns/$pod/$container: the readiness probe's port does not resolve"; continue; }
  file="$out/readyz/$ns.$pod.$container"
  pf_log="$(mktemp)"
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
    kill "$pf" 2>/dev/null || true; wait "$pf" 2>/dev/null || true
    result FAIL 3a "$ns/$pod/$container: port-forward to $port did not start ($(tr '\n' ' ' <"$pf_log" | cut -c1-160))"
    rm -f "$pf_log"; continue
  fi
  code="$(curl -sS -m "$timeout" -o "$file.json" -w '%{http_code}' "http://127.0.0.1:$local_port/readyz" 2>"$file.http")" || code="${code:-000}"
  kill "$pf" 2>/dev/null || true; wait "$pf" 2>/dev/null || true
  rm -f "$pf_log"
  echo "GET /readyz on port $port (readiness probe: $probe): $code" >>"$file.http"
  problems=""
  if jq -e . "$file.json" >/dev/null 2>&1; then
    problems="$(jq -r '[ (if .ready == false then "ready false" else empty end),
                         (if .draining == true then "draining" else empty end),
                         ((.down // [])[] | "down: \(.)"),
                         ((.checks // {}) | to_entries[] | select((.value | type) == "string" and .value != "ok") | "\(.key): \(.value)")
                       ] | join(", ")' "$file.json")"
  fi
  if [ "$code" = 200 ] && [ -z "$problems" ]; then
    result PASS 3a "$ns/$pod/$container: /readyz 200$(jq -e . "$file.json" >/dev/null 2>&1 && jq -r '(.checks // {}) | if length > 0 then " (" + (to_entries | map("\(.key) \(.value)") | join(", ")) + ")" else "" end' "$file.json")"
  else
    result FAIL 3a "$ns/$pod/$container: /readyz $code${problems:+ ($problems)}"
  fi
done <"$out/containers.tsv"

jq -n --arg context "$KUBE_CONTEXT" --arg uid "$uid" --arg version "$version" \
  --arg manifest "$(sha256 "$manifest_dir/release-manifest.json")" \
  --arg known "$known_values" --arg commit "$(git rev-parse HEAD 2>/dev/null || echo unknown)" \
  --arg at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --arg kubectl "$(kubectl version --client -o json | jq -r .clientVersion.gitVersion)" \
  '{context: $context, clusterUid: $uid, release: $version, manifestSha256: $manifest,
    knownDifferences: (if $known == "" then null else $known end), commit: $commit, at: $at, kubectl: $kubectl}' >"$out/environment.json"
rm -f "$out/containers.tsv"
if [ "$fails" -eq 0 ]; then
  echo "PASS: $(grep -c '^PASS' "$cases") pass, $(grep -c '^KNOWN' "$cases" || true) known difference(s), 0 fail" | tee "$out/verdict.txt"
else
  echo "FAIL: $fails fail, $(grep -c '^PASS' "$cases") pass, $(grep -c '^KNOWN' "$cases" || true) known difference(s)" | tee "$out/verdict.txt"
  exit 1
fi
