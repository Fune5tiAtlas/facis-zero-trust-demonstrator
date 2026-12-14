#!/usr/bin/env bash
# The dependency checks of a complete zone (docs/environments/zone-window.md, "the dependency checks of
# 15 December"): read-only, one zone per run. It changes nothing on the zone: it reads the cluster's
# identity, its namespaces, pods, workloads and Helm releases, and each component's readiness
# endpoint, the last through `kubectl port-forward` to the pod (the API server's pod proxy does not
# return the bodies on the zones). A FAIL fails the script.
#
# What is the project's is decided by namespace: the namespaces labelled ztd.facis.io/plane (the
# umbrella's plane namespaces) and those named by --namespaces. Everything in them is judged;
# everything outside them is counted, never named in the records, and a pod not finished on an image
# of the demonstrator's repository, or a release of a chart of the reference release, outside them
# fails.
#
#   1 release     release-manifest.json of the reference release, verified with cosign and required
#                 to be the release named by --tag; with --known, the release the known differences
#                 come from, verified the same way against --known-tag. The key is the one the
#                 manifest names, which must be one of the committed release keys (the interim key
#                 when it names none), unless PUBLIC_KEY is set. Both manifests are copied first;
#                 the copies are verified, read and hashed. (c) the project's namespaces: at least
#                 one, and each one --namespaces names exists
#   2 images      (a) every container (init and ephemeral containers included) of every pod of the
#                 project's namespaces not finished. A container of a workload that a Helm release of
#                 the project's namespaces declares (helm get manifest; the pod's controller, a
#                 ReplicaSet taken as its Deployment, a Job <name>-<digits> as its CronJob) runs
#                 exactly the image the release declares for it, and is then judged as below; a
#                 container the release does not declare in that workload fails, but for those the
#                 Istio injector adds and ephemeral ones. A demonstrator image (its repository holds
#                 IMAGE_REPOSITORY_MATCH, or its name is that of an image of the reference release):
#                 the digest it runs (status imageID) is that of the image of the same name in the
#                 reference manifest (PASS); with --known, a digest that the values file of one of
#                 --known-releases pins for that name, in a pod of that release (its
#                 app.kubernetes.io/instance) in --known-namespace, and that is an image of the known
#                 release, is a known difference (KNOWN, not a failure); a demonstrator image whose
#                 name is no image of the reference release (a mirror) passes at a digest that a
#                 deployment/helm/<chart>/values.yaml of the commit checked out (HEAD) pins for it.
#                 Another image: referenced by digest, and that digest is the one it runs. Anything
#                 else FAILs, a container that runs no image yet included. Pods already finished
#                 (Succeeded, Failed) are listed, not judged. (b) the pods outside the project's namespaces are counted;
#                 those not finished on an image of the demonstrator's repository fail. (c) the Helm
#                 releases of the project's namespaces must be deployed, and at least one of them
#                 must be of a chart of the reference release; the chart version is listed, not
#                 judged (the zones are installed from the repository, whose charts carry their
#                 Chart.yaml versions); releases outside are counted, and those of a chart of the
#                 reference release fail. Every status Helm lists is judged but uninstalled (Helm
#                 lists no release in status unknown)
#   3 readiness   (a) every container of a pod of the project's namespaces not finished, the native
#                 sidecars (init containers with restartPolicy Always) included: the pod runs, and
#                 when a demonstrator container, or one its release declares a demonstrator image for,
#                 has an HTTP readiness probe, a GET of that probe's path (which must start with / and
#                 hold no space or control character), port and scheme completes (curl exit 0) with
#                 200 and its body, when it is one JSON object, says ready, names no dependency down and
#                 gives "ok" for every check (a body that starts with { or [ and is not one JSON
#                 object fails);
#                 otherwise (no probe, a TCP, gRPC or exec probe, another image) the kubelet says the
#                 container is ready. Where the Istio sidecar rewrote the probe
#                 (/app-health/<container>/readyz), the application's own probe is read from the
#                 sidecar's ISTIO_KUBE_APP_PROBERS. (b) every Deployment, StatefulSet and DaemonSet of
#                 the project's namespaces has all its desired replicas ready
#
# Records go to --out (default .dev/zone-dependencies-<context>, git-ignored), written only when the
# run completes: cases.md, verdict.txt, environment.json, images.tsv, releases.tsv, workloads.tsv,
# known.jsonl (with --known), chart-pins.jsonl, readyz/<namespace>.<pod>.<container>.{http,body} and
# the marker .zone-dependencies. The namespace, pod and Helm lists and the releases' manifests the
# cases are read from stay in a temporary directory, removed at exit: they hold every pod's
# environment and other projects' names. Images are recorded without their registry host;
# kubectl's error text, and the namespaces outside the project where an image of the demonstrator's
# repository runs, go to the terminal only. An --out that is not empty is
# replaced only when it holds the marker of an earlier run; anything else is refused.
#
#   KUBE_CONTEXT=<context> EXPECTED_CLUSTER_UID=<uid> scripts/verify-zone-dependencies/check.sh \
#     --manifest DIR --tag TAG [--namespaces NS,...] [--out DIR] \
#     [--known VALUES_DIR --known-release DIR --known-tag TAG --known-namespace NS --known-releases R,...]
#
#   --manifest DIR        release-manifest.json and release-manifest.json.sig of the reference
#                         release (gh release download <tag> -p 'release-manifest.json*' -D DIR)
#   --tag TAG             the reference release's tag (v0.1.0-rc.5): the manifest must say it
#   --namespaces NS,...   the project's namespaces that carry no ztd.facis.io/plane label (the
#                         lists of each zone are in the README)
#   --known VALUES_DIR    the values files (*.yaml, one per release, named after it, subdirectories
#                         read too) whose image digests are known differences on this zone (zone A:
#                         deployment/helm/values/token-path/zone-a)
#   --known-release DIR   release-manifest.json(.sig) of the release those images come from
#   --known-tag TAG       that release's tag (v0.1.0-rc.2)
#   --known-namespace NS  the namespace those releases run in (zone A: ztd-data)
#   --known-releases R,.. the releases whose pins count, each with a values file R.yaml under --known
#                         (zone A: ztd-postgres,ztd-connector,ztd-token-store,ztd-resource,ztd-participant)
#   KUBE_CONTEXT          required: the context to read
#   EXPECTED_CLUSTER_UID  required: the UID of the cluster's kube-system namespace; nothing else is
#                         read from a cluster that answers another
#   PUBLIC_KEY            a key to verify both manifests with, in place of the one they name
#   IMAGE_REPOSITORY_MATCH  what marks a demonstrator image (default /facis-zero-trust-demonstrator/)
#   READYZ_TIMEOUT        seconds for each readiness read (default 10)
# Relative paths are taken from the directory the script is started in; the charts' images from this
# tree's committed deployment/helm. Needs bash 5, kubectl, helm, jq, curl, cosign, git and python3
# with PyYAML.
# Exit 0: every case passed; 1: a case failed; 2: the checks did not run or did not complete, and
# nothing was written to --out.
set -Eeuo pipefail
# Older bash (macOS's /bin/bash 3.2) treats an empty array as unbound and keeps the wrong exit codes.
[ "${BASH_VERSINFO[0]}" -ge 5 ] || { echo "check: needs bash 5 or later, not $BASH_VERSION" >&2; exit 2; }
here="$(pwd)"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

die() { echo "check: $*" >&2; exit 2; }
abs() { local p="$1"; while [ "${#p}" -gt 1 ] && [ "${p%/}" != "$p" ]; do p="${p%/}"; done
  case "$p" in /*) printf '%s' "$p" ;; *) printf '%s/%s' "$here" "$p" ;; esac; }
# A path as the records show it: from the repository root, or only its last part when outside it.
show() { case "$1" in "$root"/*) printf '%s' "${1#"$root"/}" ;; /*) printf '%s' "${1##*/}" ;; *) printf '%s' "$1" ;; esac; }
manifest_dir="" tag="" known_values="" known_release="" known_tag="" known_ns="" known_rels="" extra_ns="" out=""
while [ $# -gt 0 ]; do
  case "$1" in
    --manifest | --tag | --known | --known-release | --known-tag | --known-namespace | --known-releases | --namespaces | --out)
      [ $# -ge 2 ] && [ -n "$2" ] || die "$1 needs a value"
      case "$1" in
        --manifest) manifest_dir="$(abs "$2")" ;;
        --tag) tag="$2" ;;
        --known) known_values="$(abs "$2")" ;;
        --known-release) known_release="$(abs "$2")" ;;
        --known-tag) known_tag="$2" ;;
        --known-namespace) known_ns="$2" ;;
        --known-releases) known_rels="$2" ;;
        --namespaces) extra_ns="$2" ;;
        --out) out="$(abs "$2")" ;;
      esac
      shift 2 ;;
    *) die "unknown argument $1" ;;
  esac
done
[ -n "${KUBE_CONTEXT:-}" ] || die "KUBE_CONTEXT is not set"
[ -n "$manifest_dir" ] && [ -n "$tag" ] || die "--manifest and --tag are required"
# A namespace is a DNS label; a Helm release name may hold dots between labels.
label='[a-z0-9]([-a-z0-9]*[a-z0-9])?'
release_re="$label(\.$label)*"
[ -z "$extra_ns" ] || [[ "$extra_ns" =~ ^$label(,$label)*$ ]] || die "--namespaces takes namespace names separated by commas"
known_releases=()
if [ -n "$known_values$known_release$known_tag$known_ns$known_rels" ]; then
  [ -n "$known_values" ] && [ -n "$known_release" ] && [ -n "$known_tag" ] && [ -n "$known_ns" ] && [ -n "$known_rels" ] \
    || die "--known, --known-release, --known-tag, --known-namespace and --known-releases go together"
  [ -d "$known_values" ] || die "--known $known_values is not a directory"
  [[ "$known_ns" =~ ^$label$ ]] || die "--known-namespace takes one namespace name"
  [[ "$known_rels" =~ ^$release_re(,$release_re)*$ ]] || die "--known-releases takes release names separated by commas"
  IFS=, read -ra known_releases <<<"$known_rels"
fi
extra_namespaces=()
[ -z "$extra_ns" ] || IFS=, read -ra extra_namespaces <<<"$extra_ns"
for tool in kubectl helm jq curl cosign git python3; do command -v "$tool" >/dev/null || die "$tool is not on PATH"; done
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
# A run that did not get to write its records exits 2, whatever stopped it.
complete=0
cleanup() { stop_pf; rm -rf "$work"; [ "$complete" = 1 ] || exit 2; }
trap cleanup EXIT
# Stopped by a signal: exit 2 too (the EXIT trap still cleans up).
trap 'exit 2' INT TERM HUP
# Once, from the main shell: a failure inside $(...) reaches it as the failure of the line around it.
trap '[ "$BASH_SUBSHELL" -gt 0 ] || echo "check: stopped by an unexpected error at line $LINENO: nothing was written to $out" >&2; exit 2' ERR
k() { kubectl --context "$KUBE_CONTEXT" "$@"; }
sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }
# An image without its registry host (a first part with a dot or a port, or localhost), which may be
# a private one.
no_registry() { local first="${1%%/*}"
  if [ "$first" != "$1" ] && { [[ "$first" == *.* ]] || [[ "$first" == *:* ]] || [ "$first" = localhost ]; }; then
    printf '%s' "${1#*/}"; else printf '%s' "$1"; fi; }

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
# The manifest and its signature are copied before anything is read from them, and only the copies
# are verified, read and hashed: a file replaced in --manifest during the run changes nothing.
verify_manifest() { # dir copy tag id
  local dir="$1" copy="$2" want="$3" id="$4" key got f
  mkdir -p "$copy"
  for f in release-manifest.json release-manifest.json.sig; do
    { [ -f "$dir/$f" ] && cp "$dir/$f" "$copy/$f"; } \
      || { result FAIL "$id" "$(show "$dir") has no release-manifest.json and release-manifest.json.sig"; return 1; }
  done
  jq -e 'type == "object"' "$copy/release-manifest.json" >/dev/null 2>&1 \
    || { result FAIL "$id" "release-manifest.json in $(show "$dir") is not a JSON object"; return 1; }
  if [ -n "$public_key" ]; then
    key="$public_key"
  else
    # The release workflow's own choice (deploy-ionos.yml): the interim key unless the manifest names
    # another of the committed release keys.
    key="$(jq -r '.publicKey // "docs/contracts/keys/interim-cosign.pub" | tostring' "$copy/release-manifest.json")"
    case "$key" in
      docs/contracts/keys/interim-cosign.pub | docs/contracts/keys/client-cosign.pub | docs/contracts/keys/openbao-transit-cosign.pub) ;;
      *) result FAIL "$id" "the manifest names the key '$key', not one of the committed release keys"; return 1 ;;
    esac
  fi
  [ -f "$key" ] || { result FAIL "$id" "the key $(show "$key") is not there"; return 1; }
  if ! cosign verify-blob --key "$key" --signature "$copy/release-manifest.json.sig" \
      --insecure-ignore-tlog=true "$copy/release-manifest.json" >/dev/null 2>"$work/cosign.err"; then
    result FAIL "$id" "release-manifest.json in $(show "$dir") does not verify against $(show "$key") ($(tail -1 "$work/cosign.err" | cut -c1-160))"
    return 1
  fi
  got="$(jq -r '.tag // "" | tostring' "$copy/release-manifest.json")"
  [ "$got" = "$want" ] || { result FAIL "$id" "the manifest verifies against $(show "$key"), but it is that of '${got:-no tag}', not $want"; return 1; }
  jq -e '(.images | type) == "array" and (.charts | type) == "array" and
         all(.images[], .charts[]; type == "object" and (.name | type) == "string")' "$copy/release-manifest.json" >/dev/null \
    || { result FAIL "$id" "the manifest of $want has no images and charts lists of named entries"; return 1; }
  result PASS "$id" "release-manifest.json of $want verified against $(show "$key")"
}
ref="$work/manifest/release-manifest.json"
verify_manifest "$manifest_dir" "$work/manifest" "$tag" 1a || die "the reference manifest was not accepted: nothing judged"
if [ -n "$known_values" ]; then
  kref="$work/known-manifest/release-manifest.json"
  verify_manifest "$known_release" "$work/known-manifest" "$known_tag" 1b || die "the known release's manifest was not accepted: nothing judged"
  # The pins (image: {repository: ..., digest: "sha256:..."}, comments left out) of the values files
  # of the named releases only: <release>.yaml, the release that file installs.
  : >"$work/pins.txt"
  for rel in "${known_releases[@]}"; do
    found=0
    while IFS= read -r -d '' f; do
      found=1
      sed -E 's/#.*$//' "$f" | { grep -oE 'repository: *[^,}]+, *digest: *"?sha256:[0-9a-f]{64}' || true; } \
        | sed -E 's/repository: *([^,}]+), *digest: *"?(sha256:[0-9a-f]{64})/\1 \2/' \
        | while read -r repository digest; do printf '%s %s %s\n' "$rel" "$repository" "$digest"; done >>"$work/pins.txt"
    done < <(find "$known_values" -name "$rel.yaml" -type f -print0)
    [ "$found" = 1 ] || die "--known-releases names $rel, and --known $(show "$known_values") holds no $rel.yaml"
  done
  [ -s "$work/pins.txt" ] || die "the values files of --known-releases pin no image digest"
  sort -u "$work/pins.txt" | jq -R --arg ns "$known_ns" 'split(" ") | {release: .[0], namespace: $ns, name: (.[1] | split("/") | last), digest: .[2]}' \
    | jq -c --slurpfile rel "$kref" \
        '. as $k | . + {inKnownRelease: any($rel[0].images[]; .name == $k.name and .digest == $k.digest)}' >"$rec/known.jsonl"
fi

# The project's namespaces.
k get namespaces -o json >"$work/namespaces.json" || die "the namespaces could not be listed"
jq -r '.items[] | select(.metadata.labels // {} | has("ztd.facis.io/plane")) | .metadata.name' "$work/namespaces.json" | sort -u >"$work/labelled.txt"
: >"$work/named.txt"
for ns in "${extra_namespaces[@]}"; do
  if jq -e --arg n "$ns" 'any(.items[]; .metadata.name == $n)' "$work/namespaces.json" >/dev/null; then
    echo "$ns" >>"$work/named.txt"
  else
    result FAIL 1c "namespace $ns, named by --namespaces, does not exist"
  fi
done
sort -u "$work/labelled.txt" "$work/named.txt" >"$work/members.txt"
members="$(jq -R . "$work/members.txt" | jq -sc .)"
if [ -s "$work/members.txt" ]; then
  result PASS 1c "$(wc -l <"$work/members.txt" | tr -d ' ') project namespace(s): $(paste -sd, "$work/members.txt" | sed 's/,/, /g') ($(wc -l <"$work/labelled.txt" | tr -d ' ') labelled ztd.facis.io/plane)"
else
  result FAIL 1c "no project namespace: none is labelled ztd.facis.io/plane, and --namespaces names none that exists"
fi
[ -z "$known_ns" ] || grep -qxF -- "$known_ns" "$work/members.txt" \
  || die "--known-namespace $known_ns is not one of the project's namespaces"

# 2 images
yaml_images="$root/scripts/verify-zone-dependencies/yaml-images.py"
# The digests the charts' values.yaml pin, as committed (HEAD, whatever the working tree holds): a
# mirror is taken at one of them.
tracked="$(git ls-tree -r --name-only HEAD -- deployment/helm)" || die "git ls-tree failed in $root"
values_files=()
while IFS= read -r f; do
  [[ "$f" =~ ^deployment/helm/([^/]+)/values\.yaml$ ]] || continue
  mkdir -p "$work/charts/${BASH_REMATCH[1]}"
  git show "HEAD:$f" >"$work/charts/${BASH_REMATCH[1]}/values.yaml" || die "git show HEAD:$f failed"
  values_files+=("$work/charts/${BASH_REMATCH[1]}/values.yaml")
done <<<"$tracked"
[ "${#values_files[@]}" -gt 0 ] || die "no chart values.yaml is committed under deployment/helm"
python3 "$yaml_images" pins "${values_files[@]}" >"$rec/chart-pins.jsonl" 2>"$work/yaml.err" \
  || die "the charts' pins could not be read from deployment/helm: $(tail -1 "$work/yaml.err")"
# The Helm releases, read now for the images they declare, judged in 2c. Every status Helm
# lists: Helm 4 lists them all by default, Helm 3 only with --all; the uninstalled ones kept by
# --keep-history are left out. Helm never lists a release in status unknown. --max 0 is the server's
# default page, not everything.
v_helm="$(helm version --short)" || die "helm version failed"
helm_all=()
case "$v_helm" in v3.*) helm_all=(--all) ;; esac
helm --kube-context "$KUBE_CONTEXT" list -A "${helm_all[@]}" --max 100000 -o json >"$work/helm.json" \
  || die "the Helm releases could not be listed"
jq -c '[.[] | select(.status != "uninstalled")]' "$work/helm.json" >"$work/helm.live.json"
mv "$work/helm.live.json" "$work/helm.json"
# chart is <name>-<version>; a version with a pre-release part (0.1.0-rc.5) holds a dash too.
# shellcheck disable=SC2016 # jq, not shell
chart_name='def cname: (capture("^(?<n>.+)-[0-9]+\\.[0-9]+\\.[0-9]+(-[0-9A-Za-z.-]+)?(\\+[0-9A-Za-z.-]+)?$").n) // sub("-[^-]*$"; "");'
# The containers each release of the project's namespaces declares (helm get manifest, read only; the
# manifests stay in the temporary directory): a container of one of those workloads must run the
# image its release declares for it.
jq -r --argjson members "$members" '.[] | select(.namespace as $n | any($members[]; . == $n)) | [.namespace, .name] | @tsv' \
  "$work/helm.json" >"$work/member-releases.tsv"
: >"$work/declared.jsonl"
while IFS=$'\t' read -r ns rel; do
  helm --kube-context "$KUBE_CONTEXT" get manifest "$rel" -n "$ns" >"$work/manifest.yaml" 2>"$work/helm.err" \
    || die "the manifest of release $ns/$rel could not be read: $(tail -1 "$work/helm.err" | cut -c1-200)"
  python3 "$yaml_images" manifest "$rel" "$ns" <"$work/manifest.yaml" >>"$work/declared.jsonl" 2>"$work/yaml.err" \
    || die "the manifest of release $ns/$rel could not be read as YAML: $(tail -1 "$work/yaml.err")"
done <"$work/member-releases.tsv"
rm -f "$work/manifest.yaml"
: >"$work/bound.tsv"
k get pods -A -o json >"$work/pods.json" || die "the pods could not be listed"
# A demonstrator image: its repository holds the match, or its name is that of an image of the
# release. A jq filter, applied to an image reference, with $match and $names bound.
# shellcheck disable=SC2016 # jq, not shell
is_demo='(. as $i | ($i | contains($match)) or any($names[]; . == ($i | split("@")[0] | split("/") | last | split(":")[0])))'
# One line per container of the project's pods; "-" for a value that is not there, so that no field is
# empty. Kind: main, init, sidecar (an init container with restartPolicy Always) or ephemeral. The
# workload: the pod's controller, a ReplicaSet taken as its Deployment (its name less the
# pod-template-hash), or the pod itself; and, for a Job <name>-<digits>, the CronJob <name> that may
# have made it.
jq -r --arg match "$match" --argjson members "$members" --slurpfile ref "$ref" '
  ($ref[0].images | map(.name)) as $names |
  .items[] | .metadata as $m | .status as $s | select(any($members[]; . == $m.namespace)) |
  ((.spec.initContainers // []) | map(. + {kind: (if .restartPolicy == "Always" then "sidecar" else "init" end)})) +
  ((.spec.containers // []) | map(. + {kind: "main"})) +
  ((.spec.ephemeralContainers // []) | map(. + {kind: "ephemeral"})) | .[] | . as $c | ($c.image // "") as $image |
  ([($s.initContainerStatuses // []) + ($s.containerStatuses // []) + ($s.ephemeralContainerStatuses // []) | .[] |
    select(.name == $c.name) | .imageID // ""][0] // "") as $id |
  [$m.namespace, $m.name, $c.name, $c.kind, (if ($image | '"$is_demo"') then "demo" else "other" end), $image,
   (($id | capture("(?<d>sha256:[0-9a-f]{64})").d) // "-"),
   (($image | capture("@(?<d>sha256:[0-9a-f]{64})$").d) // "-"),
   ($s.phase // "Unknown"), (($m.labels // {})["app.kubernetes.io/instance"] // "-"),
   ((($m.ownerReferences // []) | map(select(.controller == true)) | .[0]) as $o |
    (($m.labels // {})["pod-template-hash"] // "") as $h |
    if $o == null then "Pod", $m.name
    elif $o.kind == "ReplicaSet" and $h != "" and ($o.name | endswith("-" + $h)) then "Deployment", ($o.name | .[0:(length - ($h | length) - 1)])
    else $o.kind, $o.name end),
   ((($m.ownerReferences // []) | map(select(.controller == true)) | .[0]) as $o |
    if $o != null and $o.kind == "Job" then ($o.name | capture("^(?<c>.+)-[0-9]+$").c // "-") else "-" end)] | @tsv' \
  "$work/pods.json" | sort -u >"$work/containers.tsv"
printf 'namespace\tpod\tcontainer\tkind\timage (no registry)\tdigest\tphase\trelease\tverdict\n' >"$rec/images.tsv"
awk -F'\t' '$5 == "demo" { found = 1 } END { exit !found }' "$work/containers.tsv" \
  || result FAIL 2a "no container of the project's namespaces runs a demonstrator image (repository matching $match)"
while IFS=$'\t' read -r ns pod container kind who image digest pinned phase instance wkind workload cron; do
  # registry[:port]/path/name[:tag][@digest] -> name
  name="${image%%@*}"; name="${name##*/}"; name="${name%%:*}"
  where="$ns/$pod/$container"
  # Bound: a release of the pod's namespace declares this workload. The images it declares for this
  # container, whether one of them is a demonstrator image, and the releases declaring the workload.
  declared="$(jq -r -s --arg ns "$ns" --arg k "$wkind" --arg w "$workload" --arg cron "$cron" --arg c "$container" \
      --arg match "$match" --slurpfile ref "$ref" '
    ($ref[0].images | map(.name)) as $names |
    [.[] | select(.namespace == $ns and ((.kind == $k and .workload == $w) or ($cron != "-" and .kind == "CronJob" and .workload == $cron)))] as $wl |
    [$wl[] | select(.container == $c)] |
    [(map(.image) | unique | join(" ")), (if any(.[]; .image | '"$is_demo"') then "demo" else "other" end),
     ($wl | map(.release) | unique | join(", "))] | join("|")' "$work/declared.jsonl")"
  # | splits fields that may be empty (a tab would not: it is whitespace to read).
  IFS='|' read -r declared_images declared_who declared_by <<<"$declared"
  [ -z "$declared_images" ] || [ "$declared_who" != demo ] || printf '%s\t%s\t%s\n' "$ns" "$pod" "$container" >>"$work/bound.tsv"
  if [ "$phase" = Succeeded ] || [ "$phase" = Failed ]; then
    verdict=INFO; result INFO 2a "$where ($name): pod $phase, not judged"
  elif [ "$digest" = - ]; then
    verdict=FAIL; result FAIL 2a "$where ($name): runs no image yet (pod $phase)"
  elif [ -n "$declared_by" ] && [ -z "$declared_images" ] && [ "$kind" != ephemeral ] \
      && [ "$container" != istio-proxy ] && [ "$container" != istio-init ] && [ "$container" != istio-validation ]; then
    # Added to the workload after its release installed it: no webhook of the zones adds it.
    verdict=FAIL; result FAIL 2a "$where: runs $(no_registry "$image") in a container release $declared_by does not declare"
  elif [ -n "$declared_images" ] && [[ " $declared_images " != *" $image "* ]]; then
    verdict=FAIL; result FAIL 2a "$where: runs $(no_registry "$image"), not the image release $declared_by declares for it ($(no_registry "${declared_images%% *}"))"
  elif [ "$who" = other ]; then
    # Not the demonstrator's: admitted by its digest (deployment/admission, ADM-NOT-DIGEST), so it must
    # name one and run it.
    if [ "$pinned" = - ]; then
      verdict=FAIL; result FAIL 2a "$where: $(no_registry "$image") is not referenced by digest"
    elif [ "$pinned" = "$digest" ]; then
      verdict=PASS; result PASS 2a "$where: $name@${digest:7:12} runs the digest it is referenced by"
    else
      verdict=FAIL; result FAIL 2a "$where: $name runs ${digest:7:12}, not the digest ${pinned:7:12} it is referenced by"
    fi
  elif jq -e --arg n "$name" --arg d "$digest" 'any(.images[]; .name == $n and .digest == $d)' "$ref" >/dev/null; then
    verdict=PASS; result PASS 2a "$where: $name@${digest:7:12} is the $tag image"
  elif [ -n "$known_values" ] && jq -e -s --arg n "$name" --arg d "$digest" --arg r "$instance" --arg ns "$ns" \
      'any(.[]; .name == $n and .digest == $d and .release == $r and .namespace == $ns and .inKnownRelease)' "$rec/known.jsonl" >/dev/null; then
    verdict=KNOWN; result KNOWN 2a "$where: $name@${digest:7:12} is a known difference, pinned for release $instance in $ns and an image of $known_tag"
  elif mirror="$(jq -r -s --arg n "$name" --arg d "$digest" --slurpfile ref "$ref" \
        'if any($ref[0].images[]; .name == $n) then "" else ([.[] | select(.name == $n and .digest == $d) | .chart][0] // "") end' \
        "$rec/chart-pins.jsonl")" && [ -n "$mirror" ]; then
    # Not an image of a release: a mirror of an upstream image (the TSA's nats and tsa-policy), taken at
    # the digest a chart pins and at no other.
    verdict=PASS; result PASS 2a "$where: $name@${digest:7:12} is a mirror, at the digest deployment/helm/$mirror pins"
  else
    if [ -z "$known_values" ]; then
      why="is not the $tag image"
    else
      why="is neither the $tag image nor a known difference"
      pinned_for="$(jq -r -s --arg n "$name" --arg d "$digest" '[.[] | select(.name == $n and .digest == $d) |
        "pinned for release \(.release) in \(.namespace)\(if .inKnownRelease then "" else ", not an image of the known release" end)"] | join("; ")' "$rec/known.jsonl")"
      [ -z "$pinned_for" ] || why="$why ($pinned_for; this pod: release $instance in $ns)"
    fi
    verdict=FAIL; result FAIL 2a "$where: $name@${digest:7:12} $why"
  fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$ns" "$pod" "$container" "$kind" "$(no_registry "$image")" "$digest" "$phase" "$instance" "$verdict" >>"$rec/images.tsv"
done <"$work/containers.tsv"
# Outside the project's namespaces: counted. A pod not finished there whose image's repository holds
# the match (another project's images may share a name with the release's) fails, its namespace
# named on the terminal: a namespace of the project left out, most likely.
jq -r --arg match "$match" --argjson members "$members" '
  .items[] | .metadata.namespace as $n | select(any($members[]; . == $n) | not) |
  [$n, (if (.status.phase // "") != "Succeeded" and (.status.phase // "") != "Failed" and
           any(((.spec.initContainers // []) + (.spec.containers // []) + (.spec.ephemeralContainers // []))[];
             .image // "" | contains($match)) then "demo" else "other" end)] | @tsv' "$work/pods.json" >"$work/outside.tsv"
outside="$(wc -l <"$work/outside.tsv" | tr -d ' ')"
outside_demo="$(awk -F'\t' '$2 == "demo"' "$work/outside.tsv" | wc -l | tr -d ' ')"
result INFO 2b "$outside pod(s) outside the project's namespaces, not judged"
# A demonstrator image outside: a namespace of the project left out of --namespaces, most likely.
[ "$outside_demo" = 0 ] || result FAIL 2b "$outside_demo pod(s) outside the project's namespaces run an image of the demonstrator's repository (their namespaces on the terminal)"
[ "$outside_demo" = 0 ] || echo "check: (terminal only, not recorded) namespaces outside the project where an image of the demonstrator's repository runs: $(awk -F'\t' '$2 == "demo" { print $1 }' "$work/outside.tsv" | sort -u | paste -sd, - | sed 's/,/, /g')" >&2

jq -r --argjson members "$members" '.[] | select(.namespace as $n | any($members[]; . == $n)) |
  [.namespace, .name, .chart, .status, (.revision | tostring)] | @tsv' "$work/helm.json" >"$work/releases.in"
outside_releases="$(jq --argjson members "$members" '[.[] | select(.namespace as $n | any($members[]; . == $n) | not)] | length' "$work/helm.json")"
outside_ours="$(jq --argjson members "$members" --slurpfile ref "$ref" "$chart_name"' ($ref[0].charts | map(.name)) as $charts |
  [.[] | select(.namespace as $n | any($members[]; . == $n) | not) | select(.chart | cname | IN($charts[]))] | length' "$work/helm.json")"
printf 'namespace\trelease\tchart\tstatus\trevision\tin %s\n' "$tag" >"$rec/releases.tsv"
judged_releases=0
while IFS=$'\t' read -r ns rel chart status revision; do
  # chart is <name>-<version>; a version with a pre-release part (0.1.0-rc.5) holds a dash too.
  cname="${chart%-*}" cver="${chart##*-}"
  if [[ "$chart" =~ ^(.+)-([0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?)$ ]]; then
    cname="${BASH_REMATCH[1]}" cver="${BASH_REMATCH[2]}"
  fi
  if jq -e --arg n "$cname" 'any(.charts[]; .name == $n)' "$ref" >/dev/null; then
    judged_releases=$((judged_releases + 1))
    inrel="$(jq -r --arg n "$cname" --arg v "$cver" '[.charts[] | select(.name == $n)] |
      if any(.[]; .version == $v) then "same version" else "chart \(.[0].version) in the release" end' "$ref")"
  else
    inrel="not a chart of the release"
  fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$ns" "$rel" "$chart" "$status" "$revision" "$inrel" >>"$rec/releases.tsv"
  if [ "$status" = deployed ]; then result PASS 2c "release $ns/$rel ($chart) deployed, revision $revision; $inrel"
  else result FAIL 2c "release $ns/$rel ($chart) is $status, revision $revision"; fi
done <"$work/releases.in"
[ "$judged_releases" -gt 0 ] || result FAIL 2c "no Helm release of a chart of $tag in the project's namespaces"
result INFO 2c "$outside_releases release(s) outside the project's namespaces, not judged"
[ "$outside_ours" = 0 ] || result FAIL 2c "$outside_ours release(s) of a chart of $tag outside the project's namespaces: a namespace of the project left out of --namespaces?"
[ "$outside_ours" = 0 ] || echo "check: (terminal only, not recorded) namespaces outside the project with a release of a chart of $tag: $(jq -r --argjson members "$members" --slurpfile ref "$ref" "$chart_name"' ($ref[0].charts | map(.name)) as $charts |
  [.[] | select(.namespace as $n | any($members[]; . == $n) | not) | select(.chart | cname | IN($charts[])) | .namespace] | unique | join(", ")' "$work/helm.json")" >&2

# 3 readiness
spec_of() { # container: its spec in $podjson, init containers included
  jq -c --arg c "$1" '[((.spec.initContainers // []) + (.spec.containers // []))[] | select(.name == $c)][0] // {}' <<<"$podjson"
}
port_of() { # container spec json, port (number or name): the port as a number
  jq -r --arg p "$2" 'if ($p | test("^[0-9]+$")) then $p else ([.ports[]? | select(.name == $p) | .containerPort][0] // empty) end' <<<"$1"
}
# A container whose readiness is not read over HTTP: the kubelet's own verdict, for a native sidecar
# from the init container statuses.
kubelet_ready() { # why
  local ready
  ready="$(jq -r --arg c "$container" '[((.status.initContainerStatuses // []) + (.status.containerStatuses // []))[] |
    select(.name == $c) | .ready][0] // false' <<<"$podjson")"
  if [ "$ready" = true ]; then result PASS 3a "$ns/$pod/$container: $1; ready by the kubelet"
  else result FAIL 3a "$ns/$pod/$container: $1; not ready by the kubelet"; fi
}
while IFS=$'\t' read -r ns pod container kind who image digest pinned phase instance wkind workload cron; do
  # Init containers that ran to completion, and ephemeral ones, have no readiness.
  [ "$kind" = main ] || [ "$kind" = sidecar ] || continue
  case "$phase" in
    Succeeded | Failed) continue ;;
    Running) ;;
    *) result FAIL 3a "$ns/$pod/$container: pod $phase, not running"; continue ;;
  esac
  podjson="$(jq --arg ns "$ns" --arg p "$pod" '.items[] | select(.metadata.namespace == $ns and .metadata.name == $p)' "$work/pods.json")"
  side=""
  [ "$kind" = main ] || side="native sidecar, "
  # A container its release declares a demonstrator image for is the project's whatever image it runs.
  if [ "$who" = other ] && ! grep -qxF -- "$ns"$'\t'"$pod"$'\t'"$container" "$work/bound.tsv"; then
    kubelet_ready "${side}not a demonstrator image"; continue
  fi
  spec="$(spec_of "$container")"
  probe="$(jq -c '.readinessProbe.httpGet // empty' <<<"$spec")"
  if [ -z "$probe" ]; then kubelet_ready "${side}no HTTP readiness probe"; continue; fi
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
    if [ -z "$probe" ]; then kubelet_ready "${side}its readiness probe behind the sidecar is not HTTP"; continue; fi
  fi
  # A path, nothing else: "@host:port/..." or a space would send curl elsewhere or split the request.
  # Judged in the JSON, before the shell takes it: $(...) drops a trailing newline.
  if [ "$(jq -r '(.path // "/") | type == "string" and test("\\A/[^[:space:][:cntrl:]]*\\z")' <<<"$probe")" != true ]; then
    result FAIL 3a "$ns/$pod/$container: the readiness probe's path does not start with / or holds a space or control character"
    continue
  fi
  port="$(port_of "$spec" "$(jq -r '.port | tostring' <<<"$probe")")"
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
  # Read as the kubelet reads it: an HTTPS probe's certificate is not verified (-k). No curl
  # configuration file (-q, which must come first), no proxy, and every connection pinned to the
  # port-forward (--connect-to): the read goes there and nowhere else. The path is sent as the probe
  # names it (--path-as-is: no // or /../ folded), as the kubelet sends it. A read that did not complete (a timeout, a body cut short) fails whatever the
  # status line said.
  curl_rc=0
  code="$(curl -q -gsS -k --path-as-is --noproxy '*' --connect-to "::127.0.0.1:$local_port" -m "$timeout" -o "$file.body" -w '%{http_code}' "$scheme://127.0.0.1:$local_port$path" 2>"$file.http")" || curl_rc=$?
  stop_pf
  code="${code:-000}"
  echo "GET $scheme $path on port $port (the readiness probe$how): HTTP $code, curl exit $curl_rc" >>"$file.http"
  problems="" checks="" parsed=0 values="" first=""
  if [ "$curl_rc" = 0 ]; then
    first="$(LC_ALL=C tr -d ' \t\r\n' <"$file.body")"
    first="${first#$'\xef\xbb\xbf'}"
    first="${first:0:1}"
  fi
  [ "$curl_rc" != 0 ] || values="$(jq -c . "$file.body" 2>/dev/null)" || parsed=$?
  if [ "$curl_rc" = 0 ] && [ "$parsed" = 0 ] && jq -e -s 'length == 1 and (.[0] | type == "object")' "$file.body" >/dev/null 2>&1; then
    problems="$(jq -r '[ (if .ready == false then "ready false" else empty end),
                         (if .draining == true then "draining" else empty end),
                         (.down // [] | if type == "array" then .[] | "down: \(if type == "string" then . else tojson end)"
                                        elif . == "" then empty else "down: \(tojson)" end),
                         (.checks // {} | if type == "object" then to_entries[] | select(.value != "ok" and .value != true) |
                                            "\(.key): \(.value | if type == "string" then . else tojson end)"
                                          else "checks not understood: \(tojson)" end)
                       ] | join(", ")' "$file.body")"
    checks="$(jq -r '.checks // {} | if type == "object" and length > 0 then " (" + (to_entries | map("\(.key) \(.value)") | join(", ")) + ")" else "" end' "$file.body")"
  elif [[ "$first" == [\{\[] ]] || [[ "$values" == [\{\[]* ]]; then
    # It starts as a JSON object or array and is not one object (it does not parse, or more follows):
    # not a body to pass on its status.
    problems="the body is not one JSON object"
  fi
  if [ "$curl_rc" != 0 ]; then
    result FAIL 3a "$ns/$pod/$container: $path $code, the read did not complete (curl exit $curl_rc)"
  elif [ "$code" = 200 ] && [ -z "$problems" ]; then
    result PASS 3a "$ns/$pod/$container: $path 200$checks"
  else
    result FAIL 3a "$ns/$pod/$container: $path $code${problems:+ ($problems)}"
  fi
done <"$work/containers.tsv"

k get deployments,statefulsets,daemonsets -A -o json >"$work/workloads.json" || die "the workloads could not be listed"
jq -r --argjson members "$members" '.items[] | select(.metadata.namespace as $n | any($members[]; . == $n)) |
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
v_cosign="$(cosign version 2>/dev/null | awk '/^GitVersion:/ { print $2 }')" || die "cosign version failed"
v_jq="$(jq --version)" || die "jq --version failed"
v_curl="$(curl --version | awk 'NR == 1 { print $2 }')" || die "curl --version failed"
known_json=null
if [ -n "$known_values" ]; then
  known_sha="$(sha256 "$kref")" || die "the known manifest could not be hashed"
  known_json="$(jq -n --arg values "$(show "$known_values")" --arg tag "$known_tag" --arg sha "$known_sha" \
    --arg ns "$known_ns" --arg releases "$known_rels" \
    '{values: $values, release: $tag, manifestSha256: $sha, namespace: $ns, releases: ($releases | split(","))}')"
fi
manifest_sha="$(sha256 "$ref")" || die "the manifest could not be hashed"
at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
jq -n --arg context "$KUBE_CONTEXT" --arg uid "$uid" --arg tag "$tag" \
  --arg manifest "$manifest_sha" --argjson known "$known_json" --argjson namespaces "$members" \
  --arg commit "$commit" --argjson clean "$clean" --arg at "$at" \
  --arg kubectl "$v_kubectl" --arg helm "$v_helm" --arg cosign "$v_cosign" --arg jq "$v_jq" --arg curl "$v_curl" \
  '{context: $context, clusterUid: $uid, release: $tag, manifestSha256: $manifest, knownDifferences: $known,
    namespaces: $namespaces, commit: $commit, clean: $clean, at: $at,
    tools: {kubectl: $kubectl, helm: $helm, cosign: $cosign, jq: $jq, curl: $curl}}' \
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
complete=1
echo "$verdict"
[ "$fails" -eq 0 ] || exit 1
