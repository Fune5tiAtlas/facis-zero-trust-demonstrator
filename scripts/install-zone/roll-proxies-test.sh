#!/usr/bin/env bash
# The refusals, the verdicts and the suggested restarts of scripts/install-zone/roll-proxies.sh, with
# no cluster: kubectl is a stub on PATH that answers the script's four lists (namespaces, pods,
# replicasets, deployments,statefulsets,daemonsets) from files this test writes, logs every call,
# and fails on any other call. Every run checks that the script made no other call, that a run that
# gave a verdict (exit 0 or 1) made all four, and that stdout holds only suggested commands; a static
# check requires the script's lines that name kubectl or kc, comments aside, to equal a fixed list
# byte for byte.
#
#   - no KUBE_CONTEXT, an empty one, no ZONE_VALUES, a missing zone file, a namespace entry that is
#     not an image by digest and an unknown argument: exit 2, and kubectl is never called; --help:
#     exit 0, with the whole exit-status sentence; a KUBE_CONTEXT with a space, ; ' $( or a
#     newline, or starting with -: exit 2, and U+01C5, U+FF41 and U+0100 under en_US.UTF-8 (C.UTF-8
#     where the host lacks it): exit 2; an accepted one is printed single-quoted in the command;
#   - a suggested command holds the context, the namespace and <kind>/<name> in single quotes;
#   - a tool that cannot do its part: exit 3, no command, no verdict: no jq on PATH; each of the
#     four lists refused (exit 1 and 2), answered in part, or answered with no, a broken, a null or
#     two documents; each single call of jq, python3, cat, mktemp and dirname made to fail; each
#     single call of jq, env, python3, mktemp and dirname made to write nothing and exit 0; each
#     single call of jq, python3 and kubectl made to write its whole answer and then exit 5;
#   - a mktemp that names another directory, with exit 0 and 1, or a path through .., a link or no
#     directory under the template's name: exit 3, and the target untouched; a silent dirname next
#     to another tree's policy values: exit 3, those never read;
#   - a temporary directory that rm does not remove, where rm fails, does nothing and exits 0, or
#     removes it and fails, and where it cannot be deleted (not as root): exit 3 in place of 0, 1, 2
#     and after a TERM, the directory named on stderr, also when nobody reads stderr, and quoted
#     when TMPDIR holds a newline and an ESC;
#   - a run whose stderr reader is gone, at once or before a PIPE, INT, QUIT, TERM or HUP during the
#     last list: exit 3; one of those signals during the cleanup: the verdict stands; a TERM at the
#     very start of the exit trap: exit 3; nothing is left in the temporary directory, which the
#     script creates under TMPDIR;
#   - sed refuses a } without a ; or a newline before it, as macOS's does, so --help runs under
#     that rule; static: no Bash 4 form and no GNU-only option of a fixed list in this file or the
#     script;
#   - a Deployment whose pods' istio-validation runs another proxyv2 image, next to a Deployment
#     without a proxy: exit 1, the pod, namespace, container and image named, and one suggested
#     restart, for the first only; every proxy on the pin: exit 0, nothing suggested;
#   - a replica set list, namespace labels and zone file entries, each larger than one command-line
#     argument may be (128 KiB on Linux): still read;
#   - a StatefulSet's and a DaemonSet's pods on another image: both suggested; two pods of one
#     StatefulSet: one suggestion; a DaemonSet with updateStrategy OnDelete: no command, the reason
#     says to delete its pods;
#   - a bare pod, a Job pod and a terminating pod on another image: named, no command, exit 1;
#   - finished (Succeeded or Failed) StatefulSet pods on another image: not counted, exit 0; only
#     finished pods with proxies: no proxy found, exit 1;
#   - a zone file with a namespaceProxyImages entry (ztd-m3-b): exit 1 whatever its pods run (on the
#     entry, on the pin, on another digest, an old istio-validation, another-named proxyv2
#     container) and also when the namespace has no pod; never a command;
#   - a proxy that is not docker.io/istio/proxyv2 in a plane namespace, and a pod with one old
#     proxyv2 and one proxy-runtime proxy: named, no command; a tag before the digest equals the
#     pin; zone A's file against ztd-m3-b's proxy runtime: no command;
#   - one case per scope rule, each with no command where the rule forbids it (a namespace without
#     the plane label, without the injection label or with istio-injection=disabled, kube-system,
#     kube-public and kube-node-lease with both, ztd-m3-b, a namespace that is not a valid name),
#     next to the same pod in tenant-b, which gets one; the plane label is read from zone-policy's
#     values;
#   - owner references: a forged uid on a StatefulSet, ReplicaSet or Deployment reference, the real
#     UID of another workload's name, kind or namespace (for a ReplicaSet's Deployment too), and a
#     reference that is not the controller: no command, the reason named;
#   - owner names with a newline, an empty label (a..b), a 64-character label, no name, a label
#     that starts or ends with - or ., and 254 or 255 characters of valid labels: no command,
#     printed as a placeholder that gives the length; a container name with a space, an
#     istio-proxy without an image in a pod whose name carries U+202E, and a pod name with U+2028:
#     placeholders;
#   - an owner kind outside the four, a ReplicaSet owned by another kind and one without an owner:
#     the fixed reason, no command, the raw kind never printed; OnDelete StatefulSets named
#     <a…>.kubectl: the name quoted, and no line of stderr folded at 80 columns starts with a bare
#     kubectl followed by a space or the end of the line;
#   - a valid 105-character pod name next to an image that holds a command, an image padded with
#     blank-looking Unicode, an image with a space, one of 256 characters and one with a newline:
#     each image a placeholder, an image of 255 characters printed; no stderr line holds kubectl
#     as a word or "rollout restart", and stdout holds only the real suggestion;
#   - no injected proxy, or only a proxyv2-mirror image: exit 1;
#   - zone files refused (exit 2, no kubectl call): not UTF-8, a date that does not exist, not a
#     mapping (file, mesh, namespaceProxyImages),
#     a namespace that is not a name or has 64 characters, an entry naming istio/proxyv2,
#     docker.io/istio/proxyv2, index.docker.io/istio/proxyv2 or registry-1.docker.io/istio/proxyv2
#     at another digest than the pin, an entry for a system namespace, mesh.mode ambient or none,
#     mesh.revision as install.sh tests it (0, false and [] refused; null and blank accepted), no
#     zone.name (ci/admission-values.yaml), an empty one or one of spaces; a pin that is not
#     docker.io/istio/proxyv2;
#   - a zone.name with a space or of 64 characters: printed as a placeholder;
#   - a json.py, yaml.py, sitecustomize.py or usercustomize.py planted in the working directory or
#     on PYTHONPATH is never loaded; a .jq in HOME, and a .jq or jq/main.jq in the working directory,
#     each hiding report lines, leave a failure unchanged;
#   - every run of the script is killed after 120 seconds, so a hang fails its case, and leaves
#     nothing in its temporary directory.
#
# Usage: scripts/install-zone/roll-proxies-test.sh     (needs jq and python3 with PyYAML)
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
script=$here/roll-proxies.sh
values=$here/../../deployment/helm/zone-policy/values.yaml
pinned=$(python3 -c 'import sys, yaml; print(yaml.safe_load(open(sys.argv[1]))["proxySocketPolicy"]["proxyImage"])' "$values")
old=docker.io/istio/proxyv2:1.0.0-test@sha256:0000000000000000000000000000000000000000000000000000000000000000
[ "$pinned" != "$old" ]
runtime=ghcr.io/example/proxy-runtime@sha256:1111111111111111111111111111111111111111111111111111111111111111
otherruntime=ghcr.io/example/proxy-runtime@sha256:2222222222222222222222222222222222222222222222222222222222222222

tmp=$(mktemp -d "${TMPDIR:-/tmp}/roll-proxies-test.XXXXXX")
trap 'rm -rf "${tmp:?}"' EXIT
mkdir -p "$tmp/bin" "$tmp/jqhome" "$tmp/work"
fails=0
fail() { printf 'FAIL: %s\n' "$*" >&2; fails=$((fails + 1)); }
pass() { printf 'ok: %s\n' "$*"; }
# expect <pass message> <fail message> <command...>: the command must succeed.
expect() { local ok=$1 ko=$2; shift 2; if "$@"; then pass "$ok"; else fail "$ko"; fi; }
# refuse <fail message> <command...>: the command must fail.
refuse() { local ko=$1; shift; if "$@"; then fail "$ko"; fi; }

# The stub: `get pods` answers pods.json, `get replicasets` replicasets.json, `get namespaces`
# namespaces.json. Every owner reference without a uid gets the canonical uid-<kind>-<namespace>-<name>,
# and so does every replica set; `get deployments,statefulsets,daemonsets` answers the objects that
# pods.json's StatefulSet and DaemonSet references and replicasets.json's Deployment references
# name, each with its canonical uid (so a reference with another uid matches nothing), the update
# strategy in strategy-<name> (RollingUpdate when there is none), and extra-controllers.json's
# items. answer-<resource>, when there is one, replaces the answer for that list, with the exit
# status in status-<resource> (0 when there is none). Any other call fails with exit 3.
cat >"$tmp/bin/kubectl" <<'STUB'
#!/usr/bin/env bash
export IN_STUB=1 # the failing tools of section 26 fail only for the script
dir=$(cd "$(dirname "$0")/.." && pwd)
jq() { HOME=$dir/jqhome command jq "$@"; }
printf '%s\n' "$*" >>"$dir/calls.log"
canon='def canon($ns): if .uid then . else .uid = "uid-\(.kind)-\($ns)-\(.name)" end;
  if .items == null then . else .items |= map(.metadata.namespace as $ns
                | if .metadata.ownerReferences then .metadata.ownerReferences |= map(canon($ns)) else . end) end'
[ "$1" = --context ] || { echo "stub kubectl: no --context first" >&2; exit 3; }
shift 2
r=${2%%,*}
if [ -f "$dir/answer-$r" ]; then
  cat "$dir/answer-$r"
  [ ! -f "$dir/status-$r" ] || { echo "stub kubectl: forbidden" >&2; exit "$(cat "$dir/status-$r")"; }
  exit 0
fi
case "$*" in
  "get pods --all-namespaces -o json") jq "$canon" "$dir/pods.json" ;;
  "get replicasets --all-namespaces -o json")
    jq "$canon"' | .items |= map(.metadata.uid //= "uid-ReplicaSet-\(.metadata.namespace)-\(.metadata.name)")' "$dir/replicasets.json" ;;
  "get namespaces -o json") cat "$dir/namespaces.json" ;;
  "get deployments,statefulsets,daemonsets --all-namespaces -o json")
    strategies=$(for f in "$dir"/strategy-*; do [ -f "$f" ] && printf '%s\t%s\n' "${f##*/strategy-}" "$(cat "$f")"; done |
      jq -R -s 'split("\n") | map(select(. != "") | split("\t") | {key: .[0], value: .[1]}) | from_entries')
    extra=$dir/extra-controllers.json; [ -f "$extra" ] || extra=/dev/null
    jq -n --argjson st "$strategies" --slurpfile x "$extra" --slurpfile pods "$dir/pods.json" --slurpfile rs "$dir/replicasets.json" '
      def obj($k; $ns; $n): {kind: $k, metadata: {name: $n, namespace: $ns, uid: "uid-\($k)-\($ns)-\($n)"},
                              spec: {updateStrategy: {type: ($st[$n] // "RollingUpdate")}}};
      {items: ([ (($pods[0].items // [])[] | .metadata.namespace as $ns | (.metadata.ownerReferences // [])[]
                  | select(.kind == "StatefulSet" or .kind == "DaemonSet") | obj(.kind; $ns; .name)),
                 ($rs[0].items[] | .metadata.namespace as $ns | (.metadata.ownerReferences // [])[]
                  | select(.controller == true and .kind == "Deployment") | obj("Deployment"; $ns; .name)) ]
               + (if $x[0] then $x[0].items else [] end) | unique)}' ;;
  *) echo "stub kubectl: unexpected call: $*" >&2; exit 3 ;;
esac
STUB
chmod +x "$tmp/bin/kubectl"
# sed as macOS has it in one respect: a } needs a ; or a newline before it.
cat >"$tmp/bin/sed" <<STUB
#!/usr/bin/env bash
for a in "\$@"; do
  b=\${a//\\\\\}/}
  case \$b in *[!\;\$'\n']\}*) echo "sed: 1: extra characters at the end of p command" >&2; exit 1 ;; esac
done
exec "$(type -P sed)" "\$@"
STUB
chmod +x "$tmp/bin/sed"
# bounded <seconds> <command...>: an alarm kills a run that hangs; macOS has no timeout command. The
# command starts with the default SIGPIPE, which Python ignores, and the default SIGINT.
bounded() {
  python3 -I -c 'import os, signal, sys
signal.signal(signal.SIGPIPE, signal.SIG_DFL); signal.signal(signal.SIGINT, signal.SIG_DFL)
signal.alarm(int(sys.argv[1])); os.execvp(sys.argv[2], sys.argv[2:])' "$@"
}
# The zone files: one without entries (every namespace takes the pin), one whose ztd-m3-b takes its
# own proxy runtime, and one whose entry is not an image by digest.
printf 'zone:\n  name: test\n' >"$tmp/zone.yaml"
printf 'zone:\n  name: test-b\nmesh:\n  namespaceProxyImages:\n    ztd-m3-b: %s\n' "$runtime" >"$tmp/zone-b.yaml"
printf 'zone:\n  name: test\nmesh:\n  namespaceProxyImages:\n    ztd-m3-b: ghcr.io/example/proxy-runtime:latest\n' >"$tmp/zone-bad.yaml"
# The namespaces as the umbrella labels them: the plane namespaces carry the plane label and the
# injection label; istio-system and plane-noinj carry the plane label without injection; outside
# carries the injection label without the plane label; kube-system, kube-public, kube-node-lease and
# Bad_NS (not a valid name) carry both; inj-off carries the plane label and istio-injection=disabled.
label=$(python3 -c 'import sys, yaml; print(yaml.safe_load(open(sys.argv[1]))["registration"]["planeLabel"])' "$values")
jq -n --arg l "$label" 'def ns($n; $labels): {metadata: {name: $n, labels: $labels}};
  {items: ([("tenant-a", "tenant-b", "ztd-m3-b", "kube-system", "kube-public", "kube-node-lease", "Bad_NS")
             | ns(.; {($l): "data", "istio-injection": "enabled"})]
   + [("istio-system", "plane-noinj") | ns(.; {($l): "management"})]
   + [ns("inj-off"; {($l): "data", "istio-injection": "disabled"})]
   + [ns("outside"; {"istio-injection": "enabled"})])}' >"$tmp/namespaces.json"

# pods <istio-validation image of web's pod>: web-5d8f-x1 (Deployment web, proxy and istio-validation
# as native-sidecar init containers) and plain-7c4b-y2 (Deployment plain, no proxy), in tenant-a.
pods() {
  jq -n --arg pinned "$pinned" --arg validation "$1" '{items: [
    {metadata: {name: "web-5d8f-x1", namespace: "tenant-a",
                ownerReferences: [{kind: "ReplicaSet", name: "web-5d8f", controller: true}]},
     spec: {initContainers: [{name: "istio-validation", image: $validation},
                             {name: "istio-proxy", image: $pinned}],
            containers: [{name: "app", image: "docker.io/library/nginx:1.29"}]},
     status: {phase: "Running"}},
    {metadata: {name: "plain-7c4b-y2", namespace: "tenant-a",
                ownerReferences: [{kind: "ReplicaSet", name: "plain-7c4b", controller: true}]},
     spec: {containers: [{name: "app", image: "docker.io/library/busybox:1.37"}]},
     status: {phase: "Running"}}]}'
}
jq -n '{items: [
  {metadata: {name: "web-5d8f", namespace: "tenant-a", ownerReferences: [{kind: "Deployment", name: "web", controller: true}]}},
  {metadata: {name: "plain-7c4b", namespace: "tenant-a", ownerReferences: [{kind: "Deployment", name: "plain", controller: true}]}}]}' \
  >"$tmp/replicasets.json"
# pod <name> <owner kind, or - for none> <owner name> <phase> <proxy image> [terminating]: one pod in
# tenant-b whose istio-proxy and istio-validation init containers run <proxy image>.
pod() {
  jq -n --arg name "$1" --arg kind "$2" --arg owner "$3" --arg phase "$4" --arg image "$5" --arg gone "${6:-}" '
    {metadata: ({name: $name, namespace: "tenant-b"}
                + (if $kind == "-" then {} else {ownerReferences: [{kind: $kind, name: $owner, controller: true}]} end)
                + (if $gone == "" then {} else {deletionTimestamp: "2026-11-24T00:00:00Z"} end)),
     spec: {initContainers: [{name: "istio-validation", image: $image}, {name: "istio-proxy", image: $image}],
            containers: [{name: "app", image: "docker.io/library/busybox:1.37"}]},
     status: {phase: $phase}}'
}
# nspod <name> <namespace> <owner kind> <owner name> <istio-proxy image> <istio-validation image>
nspod() {
  jq -n --arg name "$1" --arg ns "$2" --arg kind "$3" --arg owner "$4" --arg proxy "$5" --arg validation "$6" '
    {metadata: {name: $name, namespace: $ns, ownerReferences: [{kind: $kind, name: $owner, controller: true}]},
     spec: {initContainers: [{name: "istio-validation", image: $validation}, {name: "istio-proxy", image: $proxy}],
            containers: [{name: "app", image: "docker.io/library/busybox:1.37"}]},
     status: {phase: "Running"}}'
}
# items: the pod list kubectl returns, from the pods on stdin, into pods.json.
items() { jq -s '{items: .}' >"$tmp/pods.json"; }

run() { # run <expected status: a number, or nonzero> <label> <context, or - for unset> [args...]
  local want=$1 label=$2 context=$3 status=0
  shift 3
  : >"$tmp/calls.log"
  local zone=${ZONE-$tmp/zone.yaml}
  local -a envs=(env -u KUBE_CONTEXT -u ZONE_VALUES "TMPDIR=${TMPD:-$tmp/work}")
  [ "$context" = - ] || envs+=("KUBE_CONTEXT=$context")
  [ "$zone" = - ] || envs+=("ZONE_VALUES=$zone")
  [ -z "${PYP:-}" ] || envs+=("PYTHONPATH=$PYP")
  [ -z "${HOMEDIR:-}" ] || envs+=("HOME=$HOMEDIR")
  [ -z "${LOC:-}" ] || envs+=("LC_ALL=$LOC")
  (cd "${CWD:-.}" && bounded 120 "${envs[@]}" PATH="${NOPATH:-$tmp/bin:$PATH}" "$script" "$@") >"$tmp/stdout" 2>"$tmp/stderr" || status=$?
  cat "$tmp/stdout" "$tmp/stderr" >"$tmp/out"
  if { [ "$want" = nonzero ] && [ "$status" -ne 0 ]; } || [ "$want" = "$status" ]; then
    pass "$label (exit $status)"
  else
    fail "$label: exit $status"; sed 's/^/    /' "$tmp/out" >&2
  fi
  # A run whose rm is broken (LEAVES set) may leave its directory; this test removes it.
  if [ -n "$(ls -A "$tmp/work")" ]; then
    [ -n "${LEAVES:-}" ] || fail "$label: left files in its temporary directory"
    chmod -R u+rwx "$tmp/work"; rm -rf "${tmp:?}/work"; mkdir "$tmp/work"
  fi
  # The script reads only: a kubectl call other than its four lists fails the case, and a run that
  # got to the cluster (exit 0 or 1) made all four.
  local c
  for c in namespaces "pods --all-namespaces" "replicasets --all-namespaces" "deployments,statefulsets,daemonsets --all-namespaces"; do
    printf -- '--context %s get %s -o json\n' "$context" "$c"
  done >"$tmp/allowed"
  if grep -v -x -F -q -f "$tmp/allowed" "$tmp/calls.log"; then
    fail "$label: a kubectl call outside the script's four lists: $(grep -v -x -F -f "$tmp/allowed" "$tmp/calls.log" | head -1)"
  fi
  if { [ "$status" = 0 ] || [ "$status" = 1 ]; } && [ "${1:-}" != --help ] \
     && [ "$(sort -u "$tmp/calls.log" | wc -l)" -ne 4 ]; then
    fail "$label: the run did not read all four lists"
  fi
  # stdout holds suggested commands only, each from valid names and with its three values in single
  # quotes: zsh expands a global alias in any unquoted word of a pasted line.
  if [ "${1:-}" != --help ] && grep -v -q -E "^kubectl --context '[A-Za-z0-9._:@/-]+' -n '[a-z0-9]([-a-z0-9]*[a-z0-9])?' rollout restart '(deployment|statefulset|daemonset)/[a-z0-9]([-a-z0-9.]*[a-z0-9])?'\$" "$tmp/stdout"; then
    fail "$label: a stdout line that is not a suggested command: $(head -1 "$tmp/stdout")"
  fi
}
# cmd <namespace> <kind/name>: the suggested restart line, as the script prints it on stdout.
cmd() { printf "kubectl --context 'stub' -n '%s' rollout restart '%s'" "$1" "$2"; }
suggests() { expect "suggests $2 in $1" "no suggested restart of $2 in $1" grep -qxF -- "$(cmd "$1" "$2")" "$tmp/stdout"; }
nocmd() { refuse "suggested a restart: $1" test -s "$tmp/stdout"; }
says() { expect "$1" "not said: $1" grep -qF -- "$2" "$tmp/out"; }

# 1. No context, an empty one, no zone file, a missing one, an entry not by digest, an unknown
# argument: refused before any kubectl call.
pods "$old" | jq '.items[]' | items
run 2 "refuses to run without KUBE_CONTEXT" -
expect "no kubectl call without KUBE_CONTEXT" "kubectl called without KUBE_CONTEXT" test ! -s "$tmp/calls.log"
says "the refusal names KUBE_CONTEXT" KUBE_CONTEXT
run 2 "refuses an empty KUBE_CONTEXT" ''
expect "no kubectl call with an empty KUBE_CONTEXT" "kubectl called with an empty KUBE_CONTEXT" test ! -s "$tmp/calls.log"
ZONE=- run 2 "refuses to run without ZONE_VALUES" stub
expect "no kubectl call without ZONE_VALUES" "kubectl called without ZONE_VALUES" test ! -s "$tmp/calls.log"
says "the refusal names ZONE_VALUES" ZONE_VALUES
ZONE=$tmp/no-such.yaml run 2 "refuses a zone file that does not exist" stub
expect "no kubectl call for a missing zone file" "kubectl called for a missing zone file" test ! -s "$tmp/calls.log"
says "the refusal says the zone file is not found" 'zone file not found'
ZONE=$tmp/zone-bad.yaml run 2 "refuses a namespace entry that is not an image by digest" stub
expect "no kubectl call for a bad namespace entry" "kubectl called for a bad namespace entry" test ! -s "$tmp/calls.log"
says "the refusal names the entry" 'namespaceProxyImages.ztd-m3-b'
run 2 "refuses an unknown argument" stub --all
expect "no kubectl call on an unknown argument" "kubectl called on an unknown argument" test ! -s "$tmp/calls.log"
run 0 "--help exits 0" - --help
says "--help describes KUBE_CONTEXT" KUBE_CONTEXT
says "--help says nothing is restarted" 'it restarts nothing'
says "--help gives exit status 1 to a check that did not pass" '  1  the check ran to its end and did not pass'
says "--help gives exit status 3 to a tool failure" '3  do not use the result, whatever was printed: the check did not run to its end, since'
says "--help prints the header to its last line" 'not have been removed, and stderr names it.'
says "--help says the commands are on stdout alone" 'roll-proxies.sh 2>/dev/null'

# 2. istio-validation of web's pod on another proxyv2 image: exit 1, named, one suggestion for
# deployment/web, none for plain, which has no proxy.
run 1 "fails while istio-validation runs another proxyv2 image" stub
says "names the pod, the namespace, the container and the image" \
  "pod \"web-5d8f-x1\" in namespace \"tenant-a\", init \"istio-validation\": \"$old\" (running); expected the pin; restart suggested: deployment/\"web\""
suggests tenant-a deployment/web
refuse "suggested deployment/plain, which has no proxy" grep -q 'deployment/plain' "$tmp/out"
says "says nothing was restarted" 'nothing was restarted'
expect "one suggested command" "not exactly one suggested command" test "$(wc -l <"$tmp/stdout")" -eq 1

# 3. Every proxy on the pin: exit 0, nothing suggested.
pods "$pinned" | jq '.items[]' | items
run 0 "passes once every proxy runs the pinned image" stub
says "says every proxy runs the pin" "Every injected proxy runs the pin $pinned."
nocmd "with every proxy on the pin"

# 4. A replica set list larger than one argument may be (a zone's is ~400 KB): still resolved.
pods "$old" | jq '.items[]' | items
cp "$tmp/replicasets.json" "$tmp/replicasets.small.json"
jq --argjson n 3000 '.items += [range($n) | {metadata: {name: "filler-\(.)-0123456789abcdef", namespace: "filler-namespace-\(.)",
  ownerReferences: [{kind: "Deployment", name: "filler-deployment-\(.)", controller: true}]}}]' \
  "$tmp/replicasets.small.json" >"$tmp/replicasets.json"
size=$(wc -c <"$tmp/replicasets.json")
expect "the large replica set list is over 128 KiB ($size bytes)" "the large list is only $size bytes" test "$size" -gt 131072
run 1 "resolves the workloads from a replica set list over 128 KiB" stub
suggests tenant-a deployment/web
cp "$tmp/replicasets.small.json" "$tmp/replicasets.json"

# The same for the namespaces' labels, and for the entries of the zone file.
cp "$tmp/namespaces.json" "$tmp/namespaces.keep.json"
jq '.items += [range(2000) | {metadata: {name: "filler-\(.)", labels: {"example.org/filler-0123456789abcdef": "value-0123456789abcdef-0123456789abcdef-\(.)"}}}]' \
  "$tmp/namespaces.keep.json" >"$tmp/namespaces.json"
size=$(jq -c '[.items[].metadata.labels]' "$tmp/namespaces.json" | wc -c)
expect "the namespace labels are over 128 KiB" "the namespace labels are only $size bytes" test "$size" -gt 131072
run 1 "reads namespace labels over 128 KiB" stub
suggests tenant-a deployment/web
cp "$tmp/namespaces.keep.json" "$tmp/namespaces.json"
{ printf 'zone:\n  name: test\nmesh:\n  namespaceProxyImages:\n'
  for k in $(seq 1 1500); do printf '    filler-%s: %s\n' "$k" "$runtime"; done; } >"$tmp/zone-large.yaml"
ZONE=$tmp/zone-large.yaml run 1 "reads zone file entries over 128 KiB" stub
suggests tenant-a deployment/web

# 5. A StatefulSet (two pods) and a DaemonSet on another image: both suggested, each once.
{ pod db-0 StatefulSet db Running "$old"; pod db-1 StatefulSet db Running "$old"; pod agent-k2 DaemonSet agent Running "$old"; } | items
run 1 "fails while a StatefulSet's and a DaemonSet's proxies run another image" stub
suggests tenant-b statefulset/db
suggests tenant-b daemonset/agent
expect "suggests statefulset/db once for its two pods" "statefulset/db is not suggested exactly once" \
  test "$(grep -cxF -- "$(cmd tenant-b statefulset/db)" "$tmp/out")" -eq 1

# 6. A DaemonSet with updateStrategy OnDelete next to a RollingUpdate StatefulSet: no command for
# the DaemonSet, which is named with the advice to delete its pods; the StatefulSet still suggested.
printf OnDelete >"$tmp/strategy-agent"
{ pod db-0 StatefulSet db Running "$old"; pod agent-k2 DaemonSet agent Running "$old"; } | items
run 1 "fails while an OnDelete DaemonSet's pod runs another proxyv2 image" stub
refuse "suggested the OnDelete daemonset/agent" grep -q "rollout restart 'daemonset/agent" "$tmp/out"
suggests tenant-b statefulset/db
says "says to delete the OnDelete workload's pods" \
  "pod \"agent-k2\" in namespace \"tenant-b\", init \"istio-proxy\": \"$old\" (running); expected the pin; no restart suggested: daemonset/\"agent\" has updateStrategy OnDelete; delete its pods once they may go"
rm -f "${tmp:?}/strategy-agent"

# 7. A bare pod, a Job pod and a terminating StatefulSet pod on another image: named, no command.
{ pod debug - - Running "$old"; pod migrate-x7 Job migrate Running "$old"; pod db-0 StatefulSet db Running "$old" terminating; } | items
run 1 "fails while a bare pod, a Job pod and a terminating pod run another proxyv2 image" stub
nocmd "for a bare pod, a Job pod or a terminating pod"
says "names the bare pod" "pod \"debug\" in namespace \"tenant-b\", init \"istio-proxy\": \"$old\" (running); expected the pin; no restart suggested: no Deployment, StatefulSet or DaemonSet owns the pod"
says "names the Job pod" "pod \"migrate-x7\" in namespace \"tenant-b\", init \"istio-proxy\": \"$old\" (running)"
says "names the terminating pod" "pod \"db-0\" in namespace \"tenant-b\", init \"istio-proxy\": \"$old\" (terminating); expected the pin; no restart suggested: the pod is terminating"

# 8. Finished StatefulSet pods (Failed, Succeeded) on another image next to a pod on the pin: not
# counted, exit 0; only finished pods with proxies: no proxy found.
for phase in Failed Succeeded; do
  { pod db-0 StatefulSet db "$phase" "$old"; pod agent-k2 DaemonSet agent Running "$pinned"; } | items
  run 0 "does not count a $phase StatefulSet pod on another image" stub
  nocmd "for a $phase pod"
  refuse "named the $phase pod" grep -q 'pod db-0 ' "$tmp/out"
  pod db-0 StatefulSet db "$phase" "$pinned" | items
  run 1 "finds no proxy when the only proxy pod is $phase" stub
  says "says no proxy was found with only a $phase pod" 'no injected proxy found in context stub'
done

# 9. ztd-m3-b with its own proxy image: exit 1 whatever it runs, never a command.
entrycase() { # entrycase <label> <istio-proxy image> <istio-validation image> <expected text for istio-proxy>
  nspod guard-0 ztd-m3-b StatefulSet guard "$2" "$3" | items
  ZONE=$tmp/zone-b.yaml run 1 "fails ztd-m3-b $1" stub
  nocmd "for ztd-m3-b $1"
  says "names istio-proxy of ztd-m3-b $1" "pod \"guard-0\" in namespace \"ztd-m3-b\", init \"istio-proxy\": \"$2\" (running); $4; no restart suggested: namespace with its own proxy image"
  says "says ztd-m3-b never passes ($1)" 'namespace ztd-m3-b has its own proxy image'
}
entrycase "on its entry, istio-validation on the pin" "$runtime" "$pinned" "on its namespace image (mesh.namespaceProxyImages)"
entrycase "with both proxies on its entry" "$runtime" "$runtime" "on its namespace image (mesh.namespaceProxyImages)"
says "names istio-validation on the entry" "pod \"guard-0\" in namespace \"ztd-m3-b\", init \"istio-validation\": \"$runtime\" (running); on its namespace image"
entrycase "on another proxy-runtime digest" "$otherruntime" "$pinned" "its namespace image is $runtime"
entrycase "with istio-validation on an old proxyv2" "$runtime" "$old" "on its namespace image (mesh.namespaceProxyImages)"
says "names the old istio-validation in ztd-m3-b" "pod \"guard-0\" in namespace \"ztd-m3-b\", init \"istio-validation\": \"$old\" (running); its namespace image is $runtime"
entrycase "wholly on the pin" "$pinned" "$pinned" "its namespace image is $runtime"
nspod guard-0 ztd-m3-b StatefulSet guard "$runtime" "$runtime" \
  | jq --arg old "$old" '.spec.containers += [{name: "sidecar-two", image: $old}]' | items
ZONE=$tmp/zone-b.yaml run 1 "fails another-named proxyv2 container in ztd-m3-b" stub
says "names the other proxyv2 container" "pod \"guard-0\" in namespace \"ztd-m3-b\", container \"sidecar-two\": \"$old\" (running)"
# The entry fails the check even when ztd-m3-b has no pod and every other proxy is on the pin.
nspod db-0 tenant-b StatefulSet db "$pinned" "$pinned" | items
ZONE=$tmp/zone-b.yaml run 1 "fails a zone file with an entry whose namespace has no pod" stub
says "says the entry namespace never passes" 'namespace ztd-m3-b has its own proxy image'
refuse "claimed success with an entry" grep -q 'Every injected proxy runs the pin' "$tmp/out"

# 10. Proxies that are not docker.io/istio/proxyv2 where the pin is expected: named, no command.
nspod web-5d8f-x1 tenant-a ReplicaSet web-5d8f "$runtime" "$pinned" | items
ZONE=$tmp/zone-b.yaml run 1 "fails a proxy-runtime proxy in a namespace without an entry" stub
says "names the proxy-runtime proxy against the pin" \
  "pod \"web-5d8f-x1\" in namespace \"tenant-a\", init \"istio-proxy\": \"$runtime\" (running); expected the pin; no restart suggested: a proxy that is not docker.io/istio/proxyv2"
nocmd "for a proxy-runtime proxy"
nspod db-0 tenant-b StatefulSet db "$runtime" "$old" | items
run 1 "fails a pod with one old proxyv2 and one proxy-runtime proxy" stub
nocmd "for a pod with one old proxyv2 and one proxy-runtime proxy"
nspod guard-0 ztd-m3-b StatefulSet guard "$runtime" "$runtime" | items
ZONE=$here/../../deployment/helm/ztd/zones/zone-a.yaml run 1 "fails ztd-m3-b's proxy runtime with zone A's file" stub
nocmd "with zone A's file against ztd-m3-b"
says "names the zone of the file" 'Zone: "zone-a" '

# 11. The pin with a tag between repository and digest: equal to the pin.
tagged=${pinned%@*}:1.31.5@${pinned#*@}
nspod web-5d8f-x1 tenant-a ReplicaSet web-5d8f "$tagged" "$tagged" | items
run 0 "passes the pin with a tag between repository and digest" stub

# 12. One case per scope rule: the same stale StatefulSet pod gets no command where one rule
# forbids it, and one in tenant-b.
noscope() { # noscope <label> <namespace> <reason> [zone file]
  nspod db-0 "$2" StatefulSet db "$old" "$old" | items
  ZONE=${4:-$tmp/zone.yaml} run 1 "fails without a command: $1" stub
  nocmd "$1"
  says "gives the reason: $1" "pod \"db-0\" in namespace ${NSP:-\"$2\"}, init \"istio-proxy\": \"$old\" (running); "
  says "the reason for $1 is $3" "no restart suggested: $3"
}
noscope "a namespace without the plane label" outside "namespace without the plane label"
noscope "a plane namespace without the injection label" plane-noinj "namespace without istio-injection=enabled"
noscope "a system namespace with both labels" kube-system "system namespace"
noscope "kube-public with both labels" kube-public "system namespace"
noscope "kube-node-lease with both labels" kube-node-lease "system namespace"
noscope "a plane namespace with istio-injection=disabled" inj-off "namespace without istio-injection=enabled"
NSP='(invalid namespace, 6 chars)' noscope "a namespace whose name is not valid" Bad_NS '"db" in (invalid namespace, 6 chars) is not a valid Kubernetes name'
noscope "a namespace with its own proxy image" ztd-m3-b "namespace with its own proxy image" "$tmp/zone-b.yaml"
nspod db-0 tenant-b StatefulSet db "$old" "$old" | items
run 1 "suggests the same pod's restart in tenant-b" stub
suggests tenant-b statefulset/db
jq -n '{metadata: {name: "ztunnel-x", namespace: "istio-system", ownerReferences: [{kind: "DaemonSet", name: "ztunnel", controller: true}]},
        spec: {containers: [{name: "istio-proxy", image: "docker.io/istio/ztunnel@sha256:3333333333333333333333333333333333333333333333333333333333333333"}]},
        status: {phase: "Running"}}' | items
run 1 "fails a ztunnel-shaped istio-proxy in istio-system" stub
says "names the ztunnel-shaped proxy" "pod \"ztunnel-x\" in namespace \"istio-system\", container \"istio-proxy\": \"docker.io/istio/ztunnel@"
nocmd "in istio-system"

# 13. Owner references that do not match a listed object by UID, kind, name and namespace, and one
# that is not the controller: no command, the reason named.
unmatched() { # unmatched <label> <reference text>
  run 1 "fails without a command: $1" stub
  nocmd "$1"
  says "reports $1" "no restart suggested: the owner reference $2 does not match a listed object by UID, kind, name and namespace"
}
nspod db-0 tenant-b StatefulSet db "$old" "$old" | jq '.metadata.ownerReferences[0].uid = "forged"' | items
unmatched "a StatefulSet reference with a forged uid" 'StatefulSet/"db"'
nspod db-0 tenant-b StatefulSet 'db kubectl' "$old" "$old" | jq '.metadata.ownerReferences[0].uid = "forged"' | items
unmatched "a forged reference whose name is not valid" 'StatefulSet/(invalid name, 10 chars)'
pods "$old" | jq '.items[0].metadata.ownerReferences[0].uid = "forged" | .items[]' | items
unmatched "a ReplicaSet reference with a forged uid" 'ReplicaSet/"web-5d8f"'
jq '.items[0].metadata.ownerReferences[0].uid = "forged"' "$tmp/replicasets.small.json" >"$tmp/replicasets.json"
pods "$old" | jq '.items[]' | items
unmatched "a Deployment reference with a forged uid" 'Deployment/"web"'
cp "$tmp/replicasets.small.json" "$tmp/replicasets.json"
# A ReplicaSet whose controller reference carries the real UID of Deployment web under another name.
jq '.items[0].metadata.ownerReferences[0] |= (.name = "other" | .uid = "uid-Deployment-tenant-a-web")' "$tmp/replicasets.small.json" >"$tmp/replicasets.json"
jq -n '{items: [{kind: "Deployment", metadata: {name: "web", namespace: "tenant-a", uid: "uid-Deployment-tenant-a-web"}, spec: {}}]}' >"$tmp/extra-controllers.json"
pods "$old" | jq '.items[]' | items
unmatched "a Deployment reference with the real UID of another name" 'Deployment/"other"'
rm -f "${tmp:?}/extra-controllers.json"
cp "$tmp/replicasets.small.json" "$tmp/replicasets.json"
jq -n '{items: [
  {kind: "StatefulSet", metadata: {name: "other", namespace: "tenant-b", uid: "uid-real-other"}, spec: {}},
  {kind: "DaemonSet", metadata: {name: "db", namespace: "tenant-b", uid: "uid-real-ds-db"}, spec: {}},
  {kind: "StatefulSet", metadata: {name: "db", namespace: "tenant-a", uid: "uid-real-a-db"}, spec: {}}]}' >"$tmp/extra-controllers.json"
for uid in uid-real-other uid-real-ds-db uid-real-a-db; do
  nspod db-0 tenant-b StatefulSet db "$old" "$old" | jq --arg uid "$uid" '.metadata.ownerReferences[0].uid = $uid' | items
  unmatched "the real UID $uid of another name, kind or namespace" 'StatefulSet/"db"'
done
rm -f "${tmp:?}/extra-controllers.json"
nspod db-0 tenant-b StatefulSet db "$old" "$old" | jq '.metadata.ownerReferences[0].controller = false' | items
run 1 "fails without a command for a reference that is not the controller" stub
nocmd "through a reference that is not the controller"

# Owner kinds outside the four: (a) a pod whose owner kind is not one of them, (b) a pod whose
# ReplicaSet's owner kind is not Deployment, (c) a ReplicaSet without an owner. Each gets its fixed
# reason and no command, and the raw kind is never printed.
kindcase() { # kindcase <label> <reason>
  run 1 "fails without a command for $1" stub
  nocmd "for $1"
  says "gives the reason for $1" "no restart suggested: $2"
  refuse "printed the raw kind for $1" grep -q -e 'kubectl delete' -e 'delete ns' "$tmp/stderr"
}
pod job-x 'Job kubectl delete ns prod' migrate Running "$old" | items
kindcase "an owner kind that is not a workload's" \
  "no Deployment, StatefulSet or DaemonSet owns the pod (a bare pod or a Job pod); delete it once it may go"
jq '.items[0].metadata.ownerReferences[0].kind = "Rollout kubectl delete ns prod"' "$tmp/replicasets.small.json" >"$tmp/replicasets.json"
pods "$old" | jq '.items[]' | items
kindcase "a ReplicaSet owned by another kind" "the pod's ReplicaSet belongs to no Deployment; delete the pod once it may go"
jq 'del(.items[0].metadata.ownerReferences)' "$tmp/replicasets.small.json" >"$tmp/replicasets.json"
kindcase "a ReplicaSet without an owner" "the pod's ReplicaSet belongs to no Deployment; delete the pod once it may go"
cp "$tmp/replicasets.small.json" "$tmp/replicasets.json"

# 14. Owner names that are not valid Kubernetes names: no command, reported as a placeholder that
# gives only the length.
long=$(printf 'a%.0s' $(seq 64))
invalid() { # invalid <label> <owner name> <printed name>
  pod edge-0 StatefulSet "$2" Running "$old" | items
  run 1 "fails without a command for the owner name $1" stub
  nocmd "for the owner name $1"
  refuse "printed a raw newline of the owner name $1" grep -q 'victim' "$tmp/out"
  says "reports the owner name $1 as invalid" "no restart suggested: (invalid name, $3 chars) in \"tenant-b\" is not a valid Kubernetes name"
}
invalid "with a newline" $'db\ndaemonset tenant-b victi\nm' 29
invalid "ending in a newline" $'db\n' 3
invalid "a..b" 'a..b' 4
invalid "with a 64-character label" "$long" 64
invalid "that is empty" '' 0
invalid "starting with -" '-db' 3
invalid "starting with ." '.db' 3
invalid "ending with -" 'db-' 3
invalid "ending with ." 'db.' 3
long254=${long:1}.${long:1}.${long:1}.${long:2}
invalid "of ${#long254} characters in valid labels" "$long254" "${#long254}"
long255=${long:1}.${long:1}.${long:1}.${long:1}
invalid "of ${#long255} characters in valid labels" "$long255" "${#long255}"

# A container name that is not a valid name: a placeholder.
pod web-0 - - Running "$old" | jq '.spec.initContainers[1].name = "istio proxy"' | items
run 1 "fails a container whose name is not valid" stub
says "prints a container name that is not valid as a placeholder" 'init (invalid container name, 11 chars): '

# 15. An istio-proxy without an image, in a pod whose name carries U+202E: both are placeholders.
pod $'odd‮-0' - - Running "$pinned" | jq '.spec.initContainers[1] |= del(.image)' | items
run 1 "fails an istio-proxy without an image" stub
says "prints placeholders for the pod name and the empty image" "pod (invalid pod name, 6 chars) in namespace \"tenant-b\", init \"istio-proxy\": (invalid image, 0 chars) (running); expected the pin"

# 16. No injected proxy in the cluster; a proxyv2-mirror image is not a proxy.
pods "$old" | jq '.items[] | select(.metadata.name == "plain-7c4b-y2")' | items
run 1 "fails when the cluster has no injected proxy" stub
says "says no proxy was found" 'no injected proxy found in context stub'
pods "$old" | jq --arg i "docker.io/example/proxyv2-mirror@${old#*@}" '.items[] | select(.metadata.name == "plain-7c4b-y2") | .spec.containers[0].image = $i' | items
run 1 "does not count a proxyv2-mirror image as a proxy" stub
says "finds no proxy next to a proxyv2-mirror image" 'no injected proxy found in context stub'
# A pod name with U+2028 (a line separator): a placeholder.
pod $'odd\xe2\x80\xa8-1' - - Running "$old" | items
run 1 "fails a pod whose name carries U+2028" stub
says "prints a pod name with U+2028 as a placeholder" 'pod (invalid pod name, 6 chars) in namespace "tenant-b"'

# 17. The zone file refusals: exit 2, no kubectl call, the script's own message.
zr() { # zr <label> <file content> <message part>
  printf '%s' "$2" >"$tmp/zone-r.yaml"
  ZONE=$tmp/zone-r.yaml run 2 "refuses $1" stub
  expect "no kubectl call for $1" "kubectl called for $1" test ! -s "$tmp/calls.log"
  expect "the refusal for $1 is the script's own" "the refusal for $1 is not the script's message" grep -q "roll-proxies: .*$3" "$tmp/out"
  refuse "a traceback for $1" grep -q Traceback "$tmp/out"
}
zr "a zone file that is not a mapping" $'- a\n- b\n' 'is not a mapping'
zr "a zone file that is not UTF-8" $'zone: \xff\n' 'cannot be read as YAML'
zr "a zone file with a date that does not exist" $'zone: 2026-99-99\n' 'cannot be read as YAML'
zr "a mesh that is not a mapping" $'mesh: [1]\n' 'mesh of .* is not a mapping'
zr "a namespaceProxyImages that is not a mapping" $'mesh:\n  namespaceProxyImages: x\n' 'namespaceProxyImages of .* is not a mapping'
zr "a namespace entry that is not a name" $'mesh:\n  namespaceProxyImages:\n    Bad_NS: '"$runtime"$'\n' 'is not a namespace name'
zr "a namespace entry of 64 characters" $'mesh:\n  namespaceProxyImages:\n    '"$long: $runtime"$'\n' 'is not a namespace name'
for spelling in docker.io/istio/proxyv2 index.docker.io/istio/proxyv2 registry-1.docker.io/istio/proxyv2 istio/proxyv2; do
  zr "$spelling at another digest than the pin" $'mesh:\n  namespaceProxyImages:\n    ztd-m3-b: '"$spelling@${old#*@}"$'\n' 'at another digest than the pin'
done
zr "an entry for kube-system" $'mesh:\n  namespaceProxyImages:\n    kube-system: '"$runtime"$'\n' 'system namespace'
zr "an entry for istio-system" $'mesh:\n  namespaceProxyImages:\n    istio-system: '"$runtime"$'\n' 'system namespace'
zr "mesh.mode ambient" $'mesh:\n  mode: ambient\n' 'checks the sidecar path only'
zr "mesh.mode none" $'mesh:\n  mode: none\n' 'checks the sidecar path only'
for value in canary 0 false '[]'; do
  zr "mesh.revision: $value" $'mesh:\n  revision: '"$value"$'\n' 'sets mesh.revision'
done
nspod db-0 tenant-b StatefulSet db "$pinned" "$pinned" | items
for value in null "''" "' '"; do
  printf 'zone:\n  name: test\nmesh:\n  mode: sidecar\n  revision: %s\n' "$value" >"$tmp/zone-r.yaml"
  ZONE=$tmp/zone-r.yaml run 0 "accepts mesh.mode sidecar with mesh.revision: $value" stub
done

# 18. A scratch copy of the script with other zone-policy values: a pin that is not
# docker.io/istio/proxyv2 is refused (exit 2, no kubectl call); another plane label is the one read.
mkdir -p "$tmp/repo/scripts/install-zone" "$tmp/repo/deployment/helm/zone-policy"
cp "$script" "$tmp/repo/scripts/install-zone/"
setvalue() { python3 -c 'import sys, yaml; v = yaml.safe_load(open(sys.argv[1])); v[sys.argv[2]][sys.argv[3]] = sys.argv[4]; yaml.safe_dump(v, open(sys.argv[5], "w"))' \
  "$values" "$1" "$2" "$3" "$tmp/repo/deployment/helm/zone-policy/values.yaml"; }
setvalue proxySocketPolicy proxyImage "$runtime"
script=$tmp/repo/scripts/install-zone/roll-proxies.sh run 2 "refuses a pin that is not istio/proxyv2" stub
expect "no kubectl call for a pin that is not proxyv2" "kubectl called for a pin that is not proxyv2" test ! -s "$tmp/calls.log"
says "the refusal names the pin" 'must be docker.io/istio/proxyv2 by digest'
setvalue registration planeLabel example.org/plane
jq -n '{items: [{metadata: {name: "tenant-b", labels: {"example.org/plane": "data", "istio-injection": "enabled"}}}]}' >"$tmp/namespaces.json"
pod db-0 StatefulSet db Running "$old" | items
script=$tmp/repo/scripts/install-zone/roll-proxies.sh run 1 "reads the plane label from the values" stub
suggests tenant-b statefulset/db
cp "$tmp/namespaces.keep.json" "$tmp/namespaces.json"

# 19. A json.py, yaml.py, sitecustomize.py and usercustomize.py planted in the working directory are
# never loaded: run from it, with PYTHONPATH=., :/x or the absolute directory, and through a symlink.
mkdir -p "$tmp/plant"
for m in json yaml sitecustomize usercustomize; do printf 'raise SystemExit("PLANTED %s")\n' "$m" >"$tmp/plant/$m.py"; done
ln -s "$tmp/plant" "$tmp/link"
pod db-0 StatefulSet db Running "$pinned" | items
for pyp in '' . :/x "$tmp/plant"; do
  CWD=$tmp/plant PYP=$pyp run 0 "loads no planted module with PYTHONPATH='$pyp'" stub
  refuse "loaded a planted module with PYTHONPATH='$pyp'" grep -q PLANTED "$tmp/out"
done
CWD=$tmp/link PYP=$tmp/link run 0 "loads no planted module through a symlink to the working directory" stub
refuse "loaded a planted module through a symlink" grep -q PLANTED "$tmp/out"

# 20. jq loads nothing from the user's home or the working directory: a .jq in HOME, a .jq in the
# working directory and a jq/main.jq there, each defining length as 0 (which would turn every name
# into a placeholder and find no proxy), leave the failure and the names unchanged. (The user site
# stays, for CI's PyYAML.)
mkdir -p "$tmp/home" "$tmp/jqcwd/jq"
[ ! -d "$HOME/.local" ] || ln -s "$HOME/.local" "$tmp/home/.local"
[ ! -d "$HOME/Library/Python" ] || { mkdir "$tmp/home/Library"; ln -s "$HOME/Library/Python" "$tmp/home/Library/Python"; } # macOS
pod debug - - Running "$old" | items
printf 'def length: 0;\n' >"$tmp/home/.jq"
HOMEDIR=$tmp/home run 1 "ignores a .jq in HOME" stub
says "still names the old proxy with a .jq in HOME" "pod \"debug\" in namespace \"tenant-b\""
printf 'def length: 0;\n' >"$tmp/jqcwd/.jq"
CWD=$tmp/jqcwd run 1 "ignores a .jq in the working directory" stub
says "still names the old proxy with a .jq in the working directory" "pod \"debug\" in namespace \"tenant-b\""
rm "${tmp:?}/jqcwd/.jq"
printf 'def length: 0;\n' >"$tmp/jqcwd/jq/main.jq"
CWD=$tmp/jqcwd run 1 "ignores a jq/main.jq in the working directory" stub
says "still names the old proxy with a jq/main.jq in the working directory" "pod \"debug\" in namespace \"tenant-b\""

# 21. KUBE_CONTEXT: refused (exit 2, no kubectl call) outside [A-Za-z0-9._:@/-] or starting with
# -; printed single-quoted, as given, in the suggested command.
pods "$old" | jq '.items[]' | items
# shellcheck disable=SC2016  # literal on purpose
for ctx in 'a b' '-x' 'x;y' "x'y" '$(id)' $'x\ny'; do
  shown=$(printf %q "$ctx")
  run 2 "refuses the context $shown" "$ctx"
  expect "no kubectl call for the context $shown" "kubectl called for the context $shown" test ! -s "$tmp/calls.log"
done
# Under a UTF-8 locale (en_US.UTF-8 where the host has it, else C.UTF-8) letters outside ASCII
# are still refused: the check runs under LC_ALL=C.
loc=C.UTF-8
if locale -a 2>/dev/null | grep -qixE 'en_US\.utf-?8'; then loc=en_US.UTF-8; fi
pass "UTF-8 locale for the context check: $loc"
for ctx in $'\xc7\x85' $'\xef\xbd\x81' $'\xc4\x80' $'a\xc4\x80'; do # U+01C5, U+FF41, U+0100
  LOC=$loc run 2 "refuses the context $(printf %q "$ctx") under $loc" "$ctx"
done
ctx='arn:aws:eks:eu-1:123:cluster/z@x.y_z-1'
run 1 "accepts the context $ctx" "$ctx"
expect "prints the context as given, single-quoted" "the command does not carry the context as given" \
  grep -qxF -- "kubectl --context '$ctx' -n 'tenant-a' rollout restart 'deployment/web'" "$tmp/stdout"

# 22. A zone file without a zone.name is refused, as install.sh refuses it.
ZONE=$here/../../deployment/helm/ztd/ci/admission-values.yaml run 2 "refuses ci/admission-values.yaml, which has no zone.name" stub
says "names zone.name" 'has no zone.name'
expect "no kubectl call without a zone.name" "kubectl called without a zone.name" test ! -s "$tmp/calls.log"
printf 'zone:\n  name: ""\n' >"$tmp/zone-r.yaml"
ZONE=$tmp/zone-r.yaml run 2 "refuses an empty zone.name" stub
printf 'zone:\n  name: "   "\n' >"$tmp/zone-r.yaml"
ZONE=$tmp/zone-r.yaml run 2 "refuses a zone.name of spaces" stub
says "names zone.name for a name of spaces" 'has no zone.name'
ZONE=$here/../../deployment/helm/ztd/ci/values.yaml run 1 "accepts ci/values.yaml" stub
# A zone.name that is not a valid name, or of 64 characters: a placeholder.
pod web-0 - - Running "$pinned" | items
for zn in 'a b' "$long"; do
  printf 'zone:\n  name: "%s"\nmesh:\n  mode: sidecar\n' "$zn" >"$tmp/zone-r.yaml"
  ZONE=$tmp/zone-r.yaml run 0 "accepts the zone.name of ${#zn} characters" stub
  says "prints the zone.name of ${#zn} characters as a placeholder" "Zone: (invalid zone.name, ${#zn} chars) "
done

# 23. Every cluster string printed is one token without whitespace, or a placeholder: a valid pod
# name of 105 characters next to an image that holds a command, an image padded with blank-looking
# Unicode (U+3164, U+2800, U+FFA0, U+034F, U+FE0F, U+0301, U+00A0, U+2003, written as UTF-8 bytes
# so that the caller's locale does not matter), and an image with an interior space. Each image is
# a placeholder; no stderr line holds kubectl as a word or "rollout restart"; the stale
# StatefulSet next to them still gets its one command on stdout.
long105=$(printf 'p%.0s' $(seq 52)).$(printf 'q%.0s' $(seq 52))
base=docker.io/x/proxyv2@${old#*@}
cmdimg="$base kubectl --context 'stub' -n tenant-b rollout restart statefulset/db"
blank=$base$'\xe3\x85\xa4\xe2\xa0\x80\xef\xbe\xa0\xcd\x8f\xef\xb8\x8f\xcc\x81\xc2\xa0\xe2\x80\x83'kubectl
spaced="docker.io/x/proxy v2@${old#*@}"
{ pod "$long105" - - Running "$cmdimg"; pod debug - - Running "$blank"; pod debug2 - - Running "$spaced"
  pod db-0 StatefulSet db Running "$old"; } | items
run 1 "reports images that carry a command, blank Unicode or a space" stub
expect "one stdout line, the real suggestion" "stdout is not just the one suggestion" test "$(wc -l <"$tmp/stdout")" -eq 1
suggests tenant-b statefulset/db
says "prints the 105-character pod name as a token" "pod \"$long105\" in namespace \"tenant-b\""
says "prints the image that holds a command as a placeholder" "(invalid image, ${#cmdimg} chars)"
says "prints the image with blank Unicode as a placeholder" "(invalid image, $((${#base} + 8 + 7)) chars)"
says "prints the image with a space as a placeholder" "(invalid image, ${#spaced} chars)"
refuse "a stderr line with kubectl as a word" grep -q -E '(^|[[:space:]])kubectl([[:space:]]|$)' "$tmp/stderr"
refuse "rollout restart on stderr" grep -q -F 'rollout restart' "$tmp/stderr"
# Images at and over the 255-character cap, and one with a newline before a valid image.
max=$base$(printf 'a%.0s' $(seq $((255 - ${#base}))))
{ pod at255 - - Running "$max"; pod at256 - - Running "${max}a"; pod nl - - Running $'kubectl delete x\n'"$old"; } | items
run 1 "reports images at and over 255 characters, and one with a newline" stub
says "prints an image of 255 characters as a token" "pod \"at255\" in namespace \"tenant-b\", init \"istio-proxy\": \"$max\" "
says "prints an image of 256 characters as a placeholder" "(invalid image, 256 chars)"
says "prints an image with a newline as a placeholder" "pod \"nl\" in namespace \"tenant-b\", init \"istio-proxy\": (invalid image, $((17 + ${#old})) chars)"

# OnDelete StatefulSets named <a…>.kubectl, the prefix from 1 to 79 characters so that one of them
# puts "kubectl" at the start of a line when stderr is folded at 80 columns, were the name bare: no
# folded line starts with a bare kubectl followed by a space or the end of the line.
: >"$tmp/pods.json.in"
for k in $(seq 1 79); do
  if [ "$k" -le 63 ]; then n=$(printf 'a%.0s' $(seq "$k")).kubectl
  else n=$(printf 'a%.0s' $(seq 63)).$(printf 'b%.0s' $(seq $((k - 63)))).kubectl; fi
  printf OnDelete >"$tmp/strategy-$n"
  pod "p$k-0" StatefulSet "$n" Running "$old" >>"$tmp/pods.json.in"
done
items <"$tmp/pods.json.in"
run 1 "reports OnDelete StatefulSets whose names end in .kubectl" stub
nocmd "for an OnDelete StatefulSet"
says "quotes the OnDelete name" 'no restart suggested: statefulset/"a.kubectl" has updateStrategy OnDelete'
refuse "a folded stderr line starting with kubectl" grep -q -E '^kubectl([[:space:]]|$)' <(fold -w 80 "$tmp/stderr")
rm -f "${tmp:?}/pods.json.in" "${tmp:?}"/strategy-*

# 24. The script's lines that name kubectl or kc (comments aside) are exactly these: no other verb,
# resource, kubectl path or second command on a line. A text check cannot see a split word such as
# "kube""ctl"; the stub's call log is the run-time backstop.
cat >"$tmp/kubectl-lines" <<'LINES'
for tool in kubectl jq python3; do type -P "$tool" >/dev/null || stop "$tool is required"; done
kc() { kubectl --context "$KUBE_CONTEXT" "$@"; }
kc get namespaces -o json >"$WORK/namespaces.json" || stop "could not list the namespaces"
kc get pods --all-namespaces -o json >"$WORK/pods.json" || stop "could not list the pods"
kc get replicasets --all-namespaces -o json >"$WORK/replicasets.json" || stop "could not list the replica sets"
kc get deployments,statefulsets,daemonsets --all-namespaces -o json >"$WORK/workloads.json" || stop "could not list the workloads"
       else {command: ("kubectl --context \($context | @sh) -n \($ns | @sh)"
LINES
grep -v -E '^[[:space:]]*#' "$script" | grep -E 'kubectl|(^|[^A-Za-z0-9_])kc([^A-Za-z0-9_]|$)' >"$tmp/kubectl-found" || true
expect "names kubectl and kc only in its fixed lines" "names kubectl or kc outside its fixed lines: $(diff "$tmp/kubectl-lines" "$tmp/kubectl-found" | grep '^>' | head -1)" \
  cmp -s "$tmp/kubectl-lines" "$tmp/kubectl-found"

# 25. No jq on PATH: "jq is required", exit 3, before any kubectl call.
mkdir -p "$tmp/nojq"
for t in bash env dirname mktemp rm cat sed python3; do ln -s "$(type -P "$t")" "$tmp/nojq/$t"; done
ln -s "$tmp/bin/kubectl" "$tmp/nojq/kubectl"
NOPATH=$tmp/nojq run 3 "stops without jq on PATH" stub
says "says jq is required" 'jq is required'
expect "no kubectl call without jq" "kubectl called without jq" test ! -s "$tmp/calls.log"

# 26. A tool that fails: exit 3, no command and no verdict, whatever the tool's own status, with a
# proxy on another image in the cluster.
stopped() { # stopped <label>
  run 3 "stops: $1" stub
  nocmd "although the check stopped: $1"
  says "says the check did not run to its end: $1" 'the check did not run to its end'
  refuse "gave a verdict although the check stopped: $1" grep -q -e 'no injected proxy' -e 'Every injected proxy' "$tmp/out"
}
pods "$old" | jq '.items[]' | items
for r in namespaces pods replicasets deployments; do
  : >"$tmp/answer-$r"
  for status in 1 2; do
    echo "$status" >"$tmp/status-$r"
    stopped "kubectl refuses to list the $r with exit $status"
    says "names the failed list of $r (exit $status)" 'could not list the'
  done
  # A partial answer, as for a mixed list of which one resource is forbidden.
  echo 1 >"$tmp/status-$r"
  printf '{"items": []}\n' >"$tmp/answer-$r"
  stopped "kubectl lists the $r in part"
  rm "${tmp:?}/status-${r:?}"
  # Exit 0 with something that is not one list.
  for answer in '' '{"items": null}' '{"items": [' '[]' '{"items": []} {"items": []}'; do
    printf '%s\n' "$answer" >"$tmp/answer-$r"
    stopped "the answer for the $r is '$answer'"
    says "refuses the answer '$answer' for the $r as a list" 'is not one JSON object with items'
  done
  rm "${tmp:?}/answer-${r:?}"
done
printf '{"items": [1]}\n' >"$tmp/answer-pods"
stopped "jq cannot read a pod"
rm "${tmp:?}/answer-pods"
# broken <tool> <exit status> <n>: the script's n-th call of the tool fails.
mkdir -p "$tmp/broken"
broken() {
  rm -f "${tmp:?}/broken"/*
  : >"$tmp/tool-calls"
  cat >"$tmp/broken/$1" <<STUB
#!/usr/bin/env bash
if [ -z "\${IN_STUB:-}" ]; then
  echo x >>"$tmp/tool-calls"
  [ "\$(grep -c x "$tmp/tool-calls")" -ne "$3" ] || { echo "stub $1: failed" >&2; exit "$2"; }
fi
exec "$(type -P "$1")" "\$@"
STUB
  chmod +x "$tmp/broken/$1"
}
for t in jq python3 cat mktemp dirname; do
  broken "$t" 1 0
  NOPATH=$tmp/broken:$tmp/bin:$PATH run 1 "finds the proxy with every call of $t counted" stub
  calls=$(grep -c x "$tmp/tool-calls" || true)
  expect "the script calls $t" "the script does not call $t" test "$calls" -gt 0
  for n in $(seq 1 "$calls"); do
    for status in 1 2 5; do
      broken "$t" "$status" "$n"
      NOPATH=$tmp/broken:$tmp/bin:$PATH run 3 "stops when call $n of $t fails with exit $status" stub
      refuse "gave a verdict although call $n of $t failed with exit $status" grep -q -e 'no injected proxy' -e 'Every injected proxy' "$tmp/out"
      [ "$t" != python3 ] || says "names python3 when it fails with exit $status" 'python3 could not read the zone file'
    done
  done
done

# The script's n-th call of a tool writes nothing and exits 0, with rows, a command and a namespace
# entry to report.
export ZONE=$tmp/zone-b.yaml
for t in jq env python3 mktemp dirname; do
  broken "$t" 0 0
  NOPATH=$tmp/broken:$tmp/bin:$PATH run 1 "finds the proxy and the entry with every call of $t counted" stub
  calls=$(grep -c x "$tmp/tool-calls" || true)
  expect "the script calls $t with an entry to report" "the script does not call $t" test "$calls" -gt 0
  for n in $(seq 1 "$calls"); do
    broken "$t" 0 "$n"
    NOPATH=$tmp/broken:$tmp/bin:$PATH run 3 "stops when call $n of $t writes nothing and exits 0" stub
    nocmd "although call $n of $t wrote nothing"
    refuse "gave a verdict although call $n of $t wrote nothing" grep -q -e 'no injected proxy' -e 'Every injected proxy' "$tmp/out"
  done
done
# What a silent mktemp would lead to: files in /, which a user other than root sees refused.
broken mktemp 0 1
NOPATH=$tmp/broken:$tmp/bin:$PATH run 3 "stops on a silent mktemp" stub
refuse "a path in / after a silent mktemp" grep -q ' /facts.json' "$tmp/stderr"
says "says that mktemp gave no directory" 'mktemp gave no directory of its own'
expect "no kubectl call after a silent mktemp" "kubectl called after a silent mktemp" test ! -s "$tmp/calls.log"
# mktemp names a directory that is not the script's.
for status in 0 1; do
  mkdir "$tmp/other"; : >"$tmp/other/kept"
  printf '#!/usr/bin/env bash\necho "%s"\nexit %s\n' "$tmp/other" "$status" >"$tmp/broken/mktemp"
  NOPATH=$tmp/broken:$tmp/bin:$PATH run 3 "stops when mktemp names another directory and exits $status" stub
  expect "leaves the other directory as it was (exit status $status)" "changed the other directory (exit status $status)" \
    test "$(ls -A "$tmp/other" 2>/dev/null)" = kept
  rm -rf "${tmp:?}/other"
done
# mktemp names a directory through .. (also with six characters after the prefix), a link, or a
# directory that does not exist, each under the template's name.
while IFS='|' read -r what path; do
  mkdir -p "$tmp/tree/ot" "$tmp/tree/roll-proxies." "$tmp/tree/roll-proxies.abcdef"
  : >"$tmp/tree/ot/kept"; ln -s "$tmp/tree/ot" "$tmp/tree/roll-proxies.ghijkl"
  printf '#!/usr/bin/env bash\necho "%s"\n' "$tmp/tree/$path" >"$tmp/broken/mktemp"
  TMPD=$tmp/tree NOPATH=$tmp/broken:$tmp/bin:$PATH run 3 "stops when mktemp names $what" stub
  says "refuses $what" 'mktemp gave no directory of its own'
  expect "leaves the target as it was ($what)" "changed the target ($what)" test "$(ls -A "$tmp/tree/ot" 2>/dev/null)" = kept
  rm -rf "${tmp:?}/tree"
done <<'EOF'
a path through ..|roll-proxies.abcdef/../ot
a path through .. of six characters|roll-proxies./../ot
a link|roll-proxies.ghijkl
a directory that does not exist|roll-proxies.mnopqr
EOF
# The script's n-th call of a tool writes its whole answer and then exits 5.
late() { # late <path of the tool> <n>
  rm -f "${tmp:?}/broken"/*
  : >"$tmp/tool-calls"
  cat >"$tmp/broken/${1##*/}" <<STUB
#!/usr/bin/env bash
status=0; "$1" "\$@" || status=\$?
if [ -z "\${IN_STUB:-}" ]; then
  echo x >>"$tmp/tool-calls"
  [ "\$(grep -c x "$tmp/tool-calls")" -ne "$2" ] || exit 5
fi
exit "\$status"
STUB
  chmod +x "$tmp/broken/${1##*/}"
}
for t in "$(type -P jq)" "$(type -P python3)" "$tmp/bin/kubectl"; do
  late "$t" 0
  NOPATH=$tmp/broken:$tmp/bin:$PATH run 1 "finds the proxy and the entry with every answer of ${t##*/} counted" stub
  calls=$(grep -c x "$tmp/tool-calls" || true)
  expect "the script calls ${t##*/} for its answers" "the script does not call ${t##*/}" test "$calls" -gt 0
  for n in $(seq 1 "$calls"); do
    late "$t" "$n"
    NOPATH=$tmp/broken:$tmp/bin:$PATH run 3 "stops when call $n of ${t##*/} writes its answer and exits 5" stub
    nocmd "although call $n of ${t##*/} wrote its answer and exited 5"
    refuse "gave a verdict although call $n of ${t##*/} wrote its answer and exited 5" grep -q -e 'no injected proxy' -e 'Every injected proxy' -e 'do not pass' "$tmp/out"
  done
done
unset ZONE

# 27. Nothing stays in the temporary directory, whoever stops reading or signals the script.
# unread <label> <lines>: a run whose stderr reader goes after <lines> lines.
unread() {
  rm -f "${tmp:?}/reader-gone"
  { status=0
    trap '' PIPE # bash reports a command that a signal ended, into the same closed pipe
    bounded 120 env "TMPDIR=$tmp/work" KUBE_CONTEXT=stub "ZONE_VALUES=$tmp/zone.yaml" PATH="$tmp/signal:$tmp/bin:$PATH" \
      "$script" 2>&1 >/dev/null || status=$?
    echo "$status" >"$tmp/status"
  } | { [ "$2" -eq 0 ] || head -n "$2" >/dev/null; exec <&-; : >"$tmp/reader-gone"; }
  expect "exits 3: $1" "$1: exit $(cat "$tmp/status")" test "$(cat "$tmp/status")" = 3
  [ -n "${LEAVES:-}" ] || expect "leaves no file: $1" "$1: left files in its temporary directory" test -z "$(ls -A "$tmp/work")"
  rm -rf "${tmp:?}/work"; mkdir "$tmp/work"
}
mkdir -p "$tmp/signal"
# The directory is where this test looks for it: kubectl lists TMPDIR while the script runs.
printf '#!/usr/bin/env bash\nls -A "%s" >"%s"\nexec "%s" "$@"\n' "$tmp/work" "$tmp/seen" "$tmp/bin/kubectl" >"$tmp/signal/kubectl"
chmod +x "$tmp/signal/kubectl"
NOPATH=$tmp/signal:$tmp/bin:$PATH run 1 "finds the proxy with TMPDIR listed during the run" stub
expect "creates its temporary directory under TMPDIR" "no temporary directory under TMPDIR: $(cat "$tmp/seen")" grep -q '^roll-proxies\.' "$tmp/seen"
rm "${tmp:?}/signal/kubectl"
for n in 1 2 3 4 5; do unread "stderr's reader is gone at once ($n)" 0; done
for sig in PIPE INT QUIT TERM HUP; do
  # The last list: once the reader is gone, the signal, to the script and to kubectl as Ctrl-C sends it.
  cat >"$tmp/signal/kubectl" <<STUB
#!/usr/bin/env bash
case "\$*" in *deployments*)
  for _ in \$(seq 100); do [ ! -e "$tmp/reader-gone" ] || break; sleep 0.1; done
  kill -s $sig "\$PPID" "\$\$" ;;
esac
exec "$tmp/bin/kubectl" "\$@"
STUB
  chmod +x "$tmp/signal/kubectl"
  for n in 1 2 3; do unread "$sig during the last list, stderr's reader gone ($n)" 3; done
done
rm "${tmp:?}/signal/kubectl"
for sig in PIPE INT QUIT TERM HUP; do
  # shellcheck disable=SC2016
  printf '#!/usr/bin/env bash\nkill -s %s "$PPID" "$$"\nexec "%s" "$@"\n' "$sig" "$(type -P rm)" >"$tmp/signal/rm"
  chmod +x "$tmp/signal/rm"
  NOPATH=$tmp/signal:$tmp/bin:$PATH run 1 "keeps its verdict and removes its files when $sig comes during the cleanup" stub
done

# A copy of the script that gets a TERM as the first thing in its exit trap.
cp "$values" "$tmp/repo/deployment/helm/zone-policy/values.yaml"
awk '{ print } $0 == "on_exit() {" { print "  kill -s TERM $$" }' "$script" >"$tmp/repo/scripts/install-zone/roll-proxies.sh"
refuse "no TERM added to the copy's exit trap" cmp -s "$script" "$tmp/repo/scripts/install-zone/roll-proxies.sh"
script=$tmp/repo/scripts/install-zone/roll-proxies.sh run 3 "removes its files after a TERM at the start of its exit trap" stub

# A silent dirname, run from another tree whose pin is the image of the only proxy.
mkdir -p "$tmp/decoy/scripts/install-zone" "$tmp/decoy/deployment/helm/zone-policy"
python3 -c 'import sys, yaml; v = yaml.safe_load(open(sys.argv[1])); v["proxySocketPolicy"]["proxyImage"] = sys.argv[2]; yaml.safe_dump(v, open(sys.argv[3], "w"))' \
  "$values" "$old" "$tmp/decoy/deployment/helm/zone-policy/values.yaml"
nspod db-0 tenant-b StatefulSet db "$old" "$old" | items
broken dirname 0 1
CWD=$tmp/decoy/scripts/install-zone NOPATH=$tmp/broken:$tmp/bin:$PATH run 3 "stops on a silent dirname next to another tree's values" stub
refuse "read the pin of another tree" grep -q -F "$old" "$tmp/out"

# 28. A temporary directory that is not removed: exit 3 whatever the run would have given, and the
# directory named on stderr.
rm "${tmp:?}/signal/rm"
left() { # left <label> <context>: run 3, with the directory named once
  LEAVES=1 NOPATH=$tmp/signal:$tmp/bin:$PATH run 3 "exits 3: $1" stub
  expect "names the directory: $1" "does not name the directory once: $1" \
    test "$(grep -c "^roll-proxies: $tmp/work/roll-proxies\.[A-Za-z0-9]* may still be there, with the cluster's lists in it" "$tmp/stderr")" -eq 1
}
ways() { # ways <label>: a run that would end 0, 1 or 2, and one that a TERM ends during the last list
  pods "$pinned" | jq '.items[]' | items
  left "$1, for a run that would exit 0"
  pods "$old" | jq '.items[]' | items
  left "$1, for a run that would exit 1"
  ZONE=$tmp/zone-bad.yaml left "$1, for a refused zone file"
  # shellcheck disable=SC2016
  printf '#!/usr/bin/env bash\ncase "$*" in *deployments*) kill -s TERM "$PPID" ;; esac\nexec "%s" "$@"\n' "$tmp/bin/kubectl" >"$tmp/signal/kubectl"
  chmod +x "$tmp/signal/kubectl"
  left "$1, for a run that a TERM ends"
  rm "${tmp:?}/signal/kubectl"
}
for broken in 'fails:exit 1' 'does nothing and exits 0:exit 0' "removes it and fails:\"$(type -P rm)\" \"\$@\"; exit 1"; do
  printf '#!/usr/bin/env bash\n%s\n' "${broken#*:}" >"$tmp/signal/rm"
  chmod +x "$tmp/signal/rm"
  ways "rm ${broken%%:*}"
  LEAVES=1 unread "rm ${broken%%:*}, stderr's reader gone" 0
done
# The name is quoted: no raw newline or ESC of TMPDIR on stderr.
printf '#!/usr/bin/env bash\nexit 1\n' >"$tmp/signal/rm"
odd=$tmp/work/a$'\n'b$'\033'c
mkdir "$odd"
LEAVES=1 TMPD=$odd NOPATH=$tmp/signal:$tmp/bin:$PATH run 3 "exits 3: rm fails, with a newline and an ESC in TMPDIR" stub
expect "quotes the directory" "does not quote the directory" \
  test "$(grep -c "^roll-proxies: .*a.*b.*c/roll-proxies\..* may still be there" "$tmp/stderr")" -eq 1
refuse "a raw ESC on stderr" grep -q $'\033' "$tmp/stderr"
rm "${tmp:?}/signal/rm"
if [ "$(id -u)" -ne 0 ]; then
  # A real one: the last list's kubectl puts a file in a read-only subdirectory.
  cat >"$tmp/signal/kubectl" <<STUB
#!/usr/bin/env bash
case "\$*" in *deployments*) for d in "$tmp/work"/roll-proxies.*; do mkdir "\$d/ro"; : >"\$d/ro/f"; chmod 500 "\$d/ro"; done ;; esac
exec "$tmp/bin/kubectl" "\$@"
STUB
  chmod +x "$tmp/signal/kubectl"
  left "a directory that cannot be deleted"
  rm "${tmp:?}/signal/kubectl"
else
  pass "not run as root: a directory that cannot be deleted"
fi

# 29. Static, for macOS (/bin/bash 3.2, BSD tools): neither file uses an expansion or a builtin of
# Bash 4 or later, or a GNU-only command or option (comments aside). It looks for the forms listed
# here only; the brackets keep these two lines from matching themselves.
bash4='[$][{][^}]*@[A-Za-z][}]|[$][{][A-Za-z0-9_]+(\[[^]]*\])?(,|\^)|(^|[^A-Za-z_-])(mapfile|readarray|coproc)[[:space:]]|(declare|local|typeset) -[a-zA-Z]*[An]|[&]>>|[|][&]|[\\]u[0-9A-Fa-f]{4}'
gnu='[s]ed -[a-zA-Z]*[ir]|[s]ed .*\\[+|?sSwWb]|[g]rep -[a-zA-Z]*P|[r]eadlink -[fem]|[r]ealpath -|[s]tat -c|[d]ate -[dI]|(^|[^-])[t]imeout [0-9]'
for file in roll-proxies.sh roll-proxies-test.sh; do
  found=$(grep -n -E "$bash4" "$here/$file" | grep -v -E '^[0-9]+:[[:space:]]*#' || true)
  expect "no Bash 4 form in $file (static)" "a Bash 4 form in $file: $(head -1 <<<"$found")" test -z "$found"
  found=$(grep -n -E "$gnu" "$here/$file" | grep -v -E '^[0-9]+:[[:space:]]*#' || true)
  expect "no GNU-only form in $file (static)" "a GNU-only form in $file: $(head -1 <<<"$found")" test -z "$found"
done

[ "$fails" -eq 0 ] || { printf '%d check(s) failed\n' "$fails" >&2; exit 1; }
echo "roll-proxies: all checks passed"
