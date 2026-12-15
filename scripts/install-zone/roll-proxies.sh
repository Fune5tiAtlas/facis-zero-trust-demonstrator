#!/usr/bin/env bash
# Check, after an in-place Istio upgrade, that every injected proxy of a zone runs its expected
# image, and print the restarts that would move the others. The script only reads the cluster
# (kubectl get); it restarts nothing.
#
# A rerun of scripts/install-zone/install.sh upgrades istiod, istio-cni and the admission policy,
# but a running pod keeps the proxy it was injected with until it is recreated. This script:
#
#   1 reads the pin, proxySocketPolicy.proxyImage, and the plane label, registration.planeLabel,
#     from deployment/helm/zone-policy/values.yaml (the pin must be docker.io/istio/proxyv2 by
#     digest), and zone.name and mesh.namespaceProxyImages from the zone file (ZONE_VALUES); a
#     zone file without a zone.name is refused, as install.sh refuses it. It covers the
#     sidecar path only: a zone file whose mesh.mode is not sidecar (or absent) is refused, and so
#     is one that sets mesh.revision, as install.sh refuses it, so the injection label is
#     istio-injection=enabled. Images are compared literally by repository and digest; a tag
#     between them is ignored, as the admission policy does;
#   2 counts as a proxy every container named istio-proxy or istio-validation, init or regular (the
#     proxies are native sidecars, so both are init containers), and any other container whose
#     image is proxyv2. It compares the image in the pod's spec, not the imageID of its
#     containerStatuses, and does not check ephemeral containers. A pod that has finished
#     (Succeeded or Failed) is not counted;
#   3 compares each proxy with its namespace's expected image, the namespaceProxyImages entry or
#     else the pin, and fails, naming the pod, its namespace, the container, the image and the
#     reason, while any proxy differs, when it finds no proxy at all, and whenever the zone file has
#     a namespaceProxyImages entry: such a namespace never passes, because its image is not the pin
#     and has to be rebuilt on the new release and re-pinned (scripts/install-zone/README.md);
#   4 prints, for a pod whose proxy differs, the suggested command
#     kubectl --context '<KUBE_CONTEXT>' -n <namespace> rollout restart <kind>/<name>
#     on stdout, alone (everything else goes to stderr, so `roll-proxies.sh 2>/dev/null` shows
#     only the commands), with the context written out, only when all of these hold: the
#     namespace carries the plane label and the injection label, is not kube-system,
#     kube-public, kube-node-lease or istio-system, and has no namespaceProxyImages entry; every
#     proxy of the pod that differs runs the pin's repository; the pod is not terminating; its
#     controller is a Deployment, StatefulSet or DaemonSet found as below, without
#     updateStrategy OnDelete; and the namespace and the name are valid Kubernetes names. For
#     any other pod it says why no command is suggested.
#
# The printed workload is the pod's controller as the cluster reports it: the pod's controller
# reference, matched by UID, kind, name and namespace to a listed ReplicaSet, StatefulSet or
# DaemonSet, and for a ReplicaSet its own controller reference, matched the same way to a listed
# Deployment. Whoever can create or change a pod in that namespace decides what it names, so read
# each suggested command before running it.
#
# Usage:
#   ZONE_VALUES=deployment/helm/ztd/zones/<zone>.yaml KUBE_CONTEXT=<context> scripts/install-zone/roll-proxies.sh
#   scripts/install-zone/roll-proxies.sh -h | --help      this text
#
# Environment:
#   KUBE_CONTEXT     kubectl context (required, no default: the script names no cluster; only
#                    letters, digits and . _ : @ / -, not starting with -)
#   ZONE_VALUES      the zone file of that cluster, as given to install.sh (required, no default:
#                    install.sh's default is the kind zone, whose entries would be checked against
#                    another cluster)
#
# Needs kubectl, jq and python3 with PyYAML, taken from PATH. Every string the script prints from
# the cluster, and the zone.name, is one token without whitespace, from a strict ASCII set: a name
# that passes the Kubernetes name check (pod, namespace, container, owner, zone.name), an image of 1
# to 255 characters from [A-Za-z0-9._:/@-], or an owner kind of ReplicaSet, StatefulSet, DaemonSet
# or Deployment, the only kinds the script reports. In a stderr row every cluster name and image is
# printed as a JSON string, or as a fixed placeholder that gives only its length, such as
# "(invalid image, 214 chars)", and an owner kind only as one of those four words; so a wrapped part
# of a row can begin with at most one cluster value, a single JSON-quoted token or a placeholder;
# every cluster value on it stands between the script's own fixed words, and none holds a space, so
# none can supply more than one word of a command. The stdout commands print the names bare.
# kubectl's own error output is passed through as it is. The script runs under LC_ALL=C. jq runs
# with HOME set to an empty temporary directory, so it loads no .jq file or jq/main.jq module from
# the user's home or from the working directory. python3 keeps the user site under HOME, where CI
# installs PyYAML, so a module planted in the user's own site-packages would be loaded.
# Exit status: 0 when every proxy runs its expected image and the zone file has no namespace entry,
# 1 otherwise, 2 on a usage error or a refused file; any other non-zero status: a tool failed.
set -euo pipefail
export LC_ALL=C

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
POLICY_FILE=$HERE/../../deployment/helm/zone-policy/values.yaml

say() { printf '%s\n' "$*" >&2; }
die() { printf 'roll-proxies: %s\n' "$*" >&2; exit 1; }
# jq reads a .jq file and modules from HOME, or from the working directory when HOME is empty: it
# runs with HOME set to an empty directory of its own, removed on exit.
JQ_HOME=$(mktemp -d)
trap 'rm -rf "$JQ_HOME"' EXIT
jq() { HOME=$JQ_HOME command jq "$@"; }
usage() { sed -n '2,/^set -euo pipefail$/{/^#/s/^# \{0,1\}//p}' "$0"; }

for arg in "$@"; do
  case $arg in
    -h | --help | help) usage; exit 0 ;;
    *) printf 'roll-proxies: unknown argument: %s (see --help)\n' "$arg" >&2; exit 2 ;;
  esac
done

# The context and the zone file first, before any kubectl call: there is no default cluster.
[ -n "${KUBE_CONTEXT:-}" ] || { printf 'roll-proxies: KUBE_CONTEXT is not set; name the cluster explicitly (see --help)\n' >&2; exit 2; }
case $KUBE_CONTEXT in
  -* | *[!A-Za-z0-9._:@/-]*) printf 'roll-proxies: KUBE_CONTEXT may hold only letters, digits and . _ : @ / -, and may not start with - (see --help)\n' >&2; exit 2 ;;
esac
[ -n "${ZONE_VALUES:-}" ] || { printf "roll-proxies: ZONE_VALUES is not set; name the zone file of %s (see --help)\n" "$KUBE_CONTEXT" >&2; exit 2; }
[ -f "$ZONE_VALUES" ] || { printf 'roll-proxies: zone file not found: %s\n' "$ZONE_VALUES" >&2; exit 2; }
for tool in kubectl jq python3; do type -P "$tool" >/dev/null || die "$tool is required"; done

# Both files in one Python run, as one JSON object. python3 -E ignores PYTHONPATH and the other
# PYTHON* variables, so nothing planted on them (a sitecustomize.py included) is loaded at startup,
# and the first statement takes the working directory ('') off the import path before the script's
# own imports, so a json.py or yaml.py planted there is never loaded. -E keeps the user site, where
# CI installs PyYAML (-I would drop it; -P needs Python 3.11).
FACTS=$(python3 -E - "$POLICY_FILE" "$ZONE_VALUES" <<'PY'
import sys
sys.path[:] = [p for p in sys.path if p != ""]
import json, re
import yaml

policy_file, zone_file = sys.argv[1], sys.argv[2]
def refuse(msg):
    print(f"roll-proxies: {msg}", file=sys.stderr)
    sys.exit(2)
def load(path):
    try:
        with open(path) as f:
            return yaml.safe_load(f)
    except (OSError, yaml.YAMLError) as e:
        refuse(f"{path} cannot be read as YAML: {e}")
def mapping(value, what):
    if value is None:
        return {}
    if not isinstance(value, dict):
        refuse(f"{what} is not a mapping")
    return value

IMAGE = re.compile(r"([a-z0-9./_-]+)(:[A-Za-z0-9._-]+)?@(sha256:[a-f0-9]{64})")
NAME = re.compile(r"[a-z0-9]([-a-z0-9]*[a-z0-9])?")
SYSTEM = ("kube-system", "kube-public", "kube-node-lease", "istio-system")
def repo(r):  # for the entry refusal only: index.docker.io/, registry-1.docker.io/, docker.io/ and no registry are one repository
    return re.sub(r"^((index|registry-1)\.)?docker\.io/", "", r)

policy = mapping(load(policy_file), policy_file)
pin = mapping(policy.get("proxySocketPolicy"), f"proxySocketPolicy of {policy_file}").get("proxyImage") or ""
m = IMAGE.fullmatch(pin) if isinstance(pin, str) else None
if not m or m.group(1) != "docker.io/istio/proxyv2":
    refuse(f"proxySocketPolicy.proxyImage of {policy_file} must be docker.io/istio/proxyv2 by digest: {pin!r}")
label = mapping(policy.get("registration"), f"registration of {policy_file}").get("planeLabel") or ""
if not isinstance(label, str) or not re.fullmatch(r"([a-z0-9.-]+/)?[A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?", label):
    refuse(f"registration.planeLabel of {policy_file} is not a label key: {label!r}")

zone = mapping(load(zone_file), zone_file)
name = mapping(zone.get("zone"), f"zone of {zone_file}").get("name")
mesh = mapping(zone.get("mesh"), f"mesh of {zone_file}")
if mesh.get("mode") is not None and str(mesh.get("mode")) != "sidecar":
    refuse(f"{zone_file} sets mesh.mode {str(mesh.get('mode'))!r}; this script checks the sidecar path only")
if mesh.get("revision") is not None and str(mesh.get("revision")).strip() != "":  # install.sh's test
    refuse(f"{zone_file} sets mesh.revision; like install.sh, this script handles the default, unrevisioned istiod only")
entries = mapping(mesh.get("namespaceProxyImages"), f"mesh.namespaceProxyImages of {zone_file}")
for ns, image in entries.items():
    if not isinstance(ns, str) or len(ns) > 63 or not NAME.fullmatch(ns):
        refuse(f"mesh.namespaceProxyImages: {ns!r} is not a namespace name")
    if ns in SYSTEM:
        refuse(f"mesh.namespaceProxyImages.{ns}: a system namespace takes no proxy image of its own")
    e = IMAGE.fullmatch(image) if isinstance(image, str) else None
    if not e:
        refuse(f"mesh.namespaceProxyImages.{ns} must be an image by digest: {image!r}")
    if repo(e.group(1)) == "istio/proxyv2" and e.group(3) != m.group(3):
        refuse(f"mesh.namespaceProxyImages.{ns} names istio/proxyv2 at another digest than the pin: {image}")
if name is None or str(name).strip() == "":  # install.sh refuses an empty zone.name
    refuse(f"{zone_file} has no zone.name; it is not a zone file install.sh takes")
name = (json.dumps(name) if isinstance(name, str) and len(name) <= 63 and NAME.fullmatch(name)
        else f"(invalid zone.name, {len(str(name))} chars)")
print(json.dumps({"pin": pin, "label": label, "zone": name, "entries": entries,
                  "system": list(SYSTEM)}))
PY
) || exit 2
PINNED=$(jq -r .pin <<<"$FACTS")

kc() { kubectl --context "$KUBE_CONTEXT" "$@"; }

# The jq definitions: $f is FACTS, $nsinfo every namespace's labels.
# shellcheck disable=SC2016
JQ_DEFS='
  def repo: sub("[:@].*$"; "");
  def norm: sub(":[A-Za-z0-9._-]+@"; "@");
  def label1123: length >= 1 and length <= 63 and test("^[a-z0-9]") and test("[a-z0-9]\\z")
                 and (test("[^-a-z0-9]") | not);
  def nsname: type == "string" and label1123;
  def objname: type == "string" and length >= 1 and length <= 253 and (split(".") | all(label1123));
  def tok($what; $ok): if $ok then @json else "(invalid \($what), \(length) chars)" end;
  def imagetok: tok("image"; length >= 1 and length <= 255 and (test("[^A-Za-z0-9._:/@-]") | not));
  def proxies: [ ((.spec.initContainers // [])[] | {name, image: (.image // ""), kind: "init"}),
                 ((.spec.containers // [])[] | {name, image: (.image // ""), kind: "container"}) ]
               | map(select(.name == "istio-proxy" or .name == "istio-validation"
                            or (.image | test("(^|/)proxyv2([:@]|$)"))));
  def stale: proxies | map(select((.image | norm) != ($f.pin | norm)));
  def live: select(.status.phase != "Succeeded" and .status.phase != "Failed");
  def labels($ns): $nsinfo[$ns] // {};
  def entry($ns): $f.entries[$ns];
'

say "Context: $KUBE_CONTEXT"
say "Zone: $(jq -r .zone <<<"$FACTS") (zone.name of $ZONE_VALUES)"
say "Pinned proxy image: $PINNED"
jq -r 'to_entries[] | "Namespace proxy image of \(.key): \(.value) (never passes this check)"' <<<"$(jq -c .entries <<<"$FACTS")" >&2

namespaces=$(kc get namespaces -o json) || die "could not list the namespaces"
NSINFO=$(jq -c '[.items[] | {key: .metadata.name, value: (.metadata.labels // {})}] | from_entries' <<<"$namespaces")
pods=$(kc get pods --all-namespaces -o json) || die "could not list the pods"
replicasets=$(kc get replicasets --all-namespaces -o json) || die "could not list the replica sets"
controllers=$(kc get deployments,statefulsets,daemonsets --all-namespaces -o json) || die "could not list the workloads"

found=$(jq --argjson f "$FACTS" --argjson nsinfo "$NSINFO" "$JQ_DEFS"'[.items[] | live | proxies[]] | length' <<<"$pods")
[ "$found" -gt 0 ] || die "no injected proxy found in context $KUBE_CONTEXT; is it the zone's cluster?"

# One line per proxy that does not pass, "R" and the row as printed, every cluster string in it a
# token (tok, imagetok); and one per suggested restart, "C" <namespace> <kind> <name>,
# tab-separated, from names that passed nsname and objname. The lists go in as files, not as
# arguments: a zone's are larger than the kernel allows for one argument.
report=$(jq -r --argjson f "$FACTS" --argjson nsinfo "$NSINFO" \
  --slurpfile rs <(printf '%s' "$replicasets") --slurpfile wl <(printf '%s' "$controllers") "$JQ_DEFS"'
  def byuid: map(select(.metadata.uid != null) | {key: .metadata.uid, value: .}) | from_entries;
  def ctrl: (.metadata.ownerReferences // []) | map(select(.controller == true)) | first;
  def same($ref; $ns): . != null and .kind == $ref.kind and .metadata.name == $ref.name and .metadata.namespace == $ns;
  ($rs[0].items | map(.kind = "ReplicaSet") | byuid) as $rsu
  | ($wl[0].items | byuid) as $wlu
  | # unmatched takes only a ReplicaSet, StatefulSet, DaemonSet or Deployment reference (owner sends
    # any other kind to a fixed reason): its kind is one of those four words.
    def unmatched($o):
      {why: ("the owner reference \($o.kind)/\($o.name | tok("name"; objname)) does not match"
             + " a listed object by UID, kind, name and namespace")};
    def owner($ns):
      ctrl as $o
      | if $o == null or ($o.kind != "ReplicaSet" and $o.kind != "StatefulSet" and $o.kind != "DaemonSet") then
          {why: "no Deployment, StatefulSet or DaemonSet owns the pod (a bare pod or a Job pod); delete it once it may go"}
        elif $o.kind == "ReplicaSet" then
          $rsu[$o.uid // ""] as $r
          | if ($r | same($o; $ns)) | not then unmatched($o)
            else ($r | ctrl) as $d
            | if $d == null or $d.kind != "Deployment" then {why: "the pod'"'"'s ReplicaSet belongs to no Deployment; delete the pod once it may go"}
              elif ($wlu[$d.uid // ""] | same($d; $ns)) then {kind: "deployment", name: $d.name, strategy: "RollingUpdate"}
              else unmatched($d) end end
        elif ($wlu[$o.uid // ""] | same($o; $ns)) then
          {kind: ($o.kind | ascii_downcase), name: $o.name, strategy: ($wlu[$o.uid].spec.updateStrategy.type // "RollingUpdate")}
        else unmatched($o) end;
    def advice($ns; $s):
      if .metadata.deletionTimestamp != null then {why: "the pod is terminating; check again once it is gone"}
      elif ($f.system | index($ns)) != null then {why: "system namespace"}
      elif labels($ns)[$f.label] == null then {why: "namespace without the plane label"}
      elif labels($ns)["istio-injection"] != "enabled" then {why: "namespace without istio-injection=enabled"}
      elif ($s | all(.image | repo == ($f.pin | repo))) | not then {why: "a proxy that is not \($f.pin | repo); find where it comes from"}
      else owner($ns)
        | if .why then .
          elif (($ns | nsname) and (.name | objname)) | not then {why: "\(.name | tok("name"; objname)) in \($ns | tok("namespace"; nsname)) is not a valid Kubernetes name"}
          elif .strategy == "OnDelete" then {why: "\(.kind)/\(.name | @json) has updateStrategy OnDelete; delete its pods once they may go"}
          else . end end;
    .items[] | live | . as $p | .metadata.namespace as $ns
    | (if entry($ns) != null then {s: proxies, adv: {why: "namespace with its own proxy image; rebuild that image on the new release and re-pin it"}}
       else stale as $s | {s: $s, adv: ($p | advice($ns; $s))} end) as $v
    | select($v.s | length > 0)
    | ($v.s[] | "R  pod \($p.metadata.name | tok("pod name"; objname)) in namespace \($ns | tok("namespace"; nsname)), \(.kind) \(.name | tok("container name"; nsname)): \(.image | imagetok)"
                + " (\(if $p.metadata.deletionTimestamp == null then "running" else "terminating" end)); "
                + (if entry($ns) == null then "expected the pin"
                   elif (.image | norm) == (entry($ns) | norm) then "on its namespace image (mesh.namespaceProxyImages)"
                   else "its namespace image is \(entry($ns))" end) + "; "
                + (if $v.adv.why then "no restart suggested: \($v.adv.why)"
                   else "restart suggested: \($v.adv.kind)/\($v.adv.name | @json)" end)),
      (if $v.adv.why then empty else ["C", $ns, $v.adv.kind, $v.adv.name] | @tsv end)' <<<"$pods")
entries=$(jq -r '.entries | keys[]' <<<"$FACTS")

if [ -z "$report" ] && [ -z "$entries" ]; then
  say "Every injected proxy runs the pin $PINNED."
  exit 0
fi
if [ -n "$report" ]; then
  printf 'roll-proxies: these proxies do not pass (the pin is %s):\n' "$PINNED" >&2
  sed -n 's/^R//p' <<<"$report" >&2
fi
if grep -q '^C' <<<"$report"; then
  printf 'roll-proxies: suggested restarts, on stdout; nothing was restarted. Each names the controller the cluster reports for the pod: read it before running it.\n' >&2
  sort -u <<<"$report" | while IFS=$'\t' read -r tag ns kind name; do
    [ "$tag" = C ] || continue
    printf "kubectl --context '%s' -n %s rollout restart %s/%s\n" "$KUBE_CONTEXT" "$ns" "$kind" "$name"
  done
fi
for ns in $entries; do
  printf 'roll-proxies: namespace %s has its own proxy image (mesh.namespaceProxyImages of %s): it never passes this check; rebuild that image on the new release and re-pin it (scripts/install-zone/README.md).\n' "$ns" "$ZONE_VALUES" >&2
done
exit 1
