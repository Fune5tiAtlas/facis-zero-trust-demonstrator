#!/usr/bin/env bash
# Read-only collection of the mesh-coverage inputs of one cluster (ZT-01).
# Only `kubectl get` and `kubectl logs` are used: no exec, no port-forward, no proxy, no write.
# Usage: collect.sh <kubeconfig> <context|-> <out dir>
set -euo pipefail
kc=$1 ctx=$2 out=$3
mkdir -p "$out"
k=(kubectl --kubeconfig "$kc" --request-timeout=60s)
[ "$ctx" != "-" ] && k+=(--context "$ctx")
# ponytail: one JSON file per kind; a kind the cluster does not serve is recorded as absent, not as empty.
for r in namespaces pods services deployments statefulsets daemonsets jobs cronjobs replicasets \
         peerauthentications.security.istio.io authorizationpolicies.security.istio.io \
         sidecars.networking.istio.io destinationrules.networking.istio.io \
         clusterspiffeids.spire.spiffe.io networkpolicies ciliumnetworkpolicies.cilium.io \
         mutatingwebhookconfigurations; do
  f="$out/${r%%.*}.json"
  if ! "${k[@]}" get "$r" -A -o json >"$f" 2>"$f.err"; then
    echo "absent or unreadable: $r ($(head -c 200 "$f.err"))" >&2
    echo '{"items":[],"_unreadable":true}' >"$f"
  fi
  rm -f "$f.err"
done
"${k[@]}" get configmap -n istio-system -o json >"$out/istio-configmaps.json"
"${k[@]}" version -o json >"$out/version.json" 2>/dev/null || true
date -u +%Y-%m-%dT%H:%M:%SZ >"$out/collected-at.txt"
# Denial lines in each sidecar's log (the mesh Telemetry logs denials only). Counts only, no line kept.
printf 'namespace\tpod\tpod_start\tproxy_log_lines\tdenial_lines\n' >"$out/proxy-denials.tsv"
jq -r '.items[] | select(.status.phase=="Running") | select(.metadata.annotations["sidecar.istio.io/status"])
       | [.metadata.namespace, .metadata.name, .status.startTime] | @tsv' "$out/pods.json" |
while IFS=$'\t' read -r ns pod start; do
  log=$("${k[@]}" logs -n "$ns" "$pod" -c istio-proxy 2>/dev/null || true)
  printf '%s\t%s\t%s\t%s\t%s\n' "$ns" "$pod" "$start" "$(grep -c . <<<"$log" || true)" \
    "$(grep -cE 'rbac_access_denied|filter_chain_not_found' <<<"$log" || true)" >>"$out/proxy-denials.tsv"
done
date -u +%Y-%m-%dT%H:%M:%SZ >"$out/logs-read-at.txt"
