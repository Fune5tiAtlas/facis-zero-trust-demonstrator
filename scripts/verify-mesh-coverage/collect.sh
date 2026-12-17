#!/usr/bin/env bash
# Read-only collection of the mesh-coverage inputs of one cluster (ZT-01).
# Only `kubectl get`, `kubectl logs` and `kubectl version` are used: no exec, no port-forward, no proxy, no write.
# Usage: collect.sh <kubeconfig> <context|-> <out dir outside the repository>
# The out dir holds raw pod specs and ConfigMaps (environment values): it is created private (0700)
# and refused inside the repository. Commit only what inventory.py derives from it.
set -euo pipefail
kc=$1 ctx=$2 out=$3
repo=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
# Refuse a destination inside the repository before creating or changing anything.
if [ -e "$out" ] || [ -L "$out" ]; then  # resolve the destination itself (a symlink included)
  real=$(cd "$out" 2>/dev/null && pwd -P) || { echo "refused: $out is not a usable directory" >&2; exit 125; }
else
  parent=$(cd "$(dirname "$out")" 2>/dev/null && pwd -P) || { echo "refused: parent of $out does not exist" >&2; exit 125; }
  real=$parent/$(basename "$out")
fi
case "$real/" in "$(cd "$repo" && pwd -P)/"*) echo "refused: $out is inside the repository" >&2; exit 125;; esac
mkdir -p "$out" && chmod 700 "$out"
k=(kubectl --kubeconfig "$kc" --request-timeout=60s)
[ "$ctx" != "-" ] && k+=(--context "$ctx")
# A kind the API does not serve is recorded as absent; any other failed read as unreadable, which
# inventory.py turns into an incomplete result (exit 2), never into "nothing there".
for r in namespaces pods services deployments statefulsets daemonsets jobs cronjobs replicasets \
         peerauthentications.security.istio.io authorizationpolicies.security.istio.io \
         sidecars.networking.istio.io destinationrules.networking.istio.io \
         clusterspiffeids.spire.spiffe.io networkpolicies ciliumnetworkpolicies.cilium.io \
         mutatingwebhookconfigurations; do
  f="$out/${r%%.*}.json"
  if ! "${k[@]}" get "$r" -A -o json >"$f" 2>"$f.err"; then
    if grep -q "doesn't have a resource type" "$f.err"; then
      echo "absent: $r" >&2; echo '{"items":[],"_absent":true}' >"$f"
    else
      echo "unreadable: $r ($(head -c 200 "$f.err"))" >&2; echo '{"items":[],"_unreadable":true}' >"$f"
    fi
  fi
  rm -f "$f.err"
done
"${k[@]}" get configmap -n istio-system -o json >"$out/istio-configmaps.json"
"${k[@]}" version -o json >"$out/version.json" 2>/dev/null || true
date -u +%Y-%m-%dT%H:%M:%SZ >"$out/collected-at.txt"
# Denial lines in each sidecar's current log (the mesh Telemetry logs denials only). Counts only, no
# line kept; a failed read is recorded as such, not as zero.
printf 'namespace\tpod\tpod_start\tlog_read\tproxy_log_lines\tdenial_lines\n' >"$out/proxy-denials.tsv"
jq -r '.items[] | select(.status.phase=="Running") | select(.metadata.annotations["sidecar.istio.io/status"])
       | [.metadata.namespace, .metadata.name, .status.startTime] | @tsv' "$out/pods.json" |
while IFS=$'\t' read -r ns pod start; do
  if log=$("${k[@]}" logs -n "$ns" "$pod" -c istio-proxy 2>/dev/null); then
    printf '%s\t%s\t%s\tok\t%s\t%s\n' "$ns" "$pod" "$start" "$(grep -c . <<<"$log" || true)" \
      "$(grep -cE 'rbac_access_denied|filter_chain_not_found' <<<"$log" || true)" >>"$out/proxy-denials.tsv"
  else
    printf '%s\t%s\t%s\tFAILED\t-\t-\n' "$ns" "$pod" "$start" >>"$out/proxy-denials.tsv"
  fi
done
date -u +%Y-%m-%dT%H:%M:%SZ >"$out/logs-read-at.txt"
