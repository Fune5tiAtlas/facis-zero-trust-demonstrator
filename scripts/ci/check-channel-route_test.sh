#!/usr/bin/env bash
# Cases for check-channel-route.sh: the shipped chart passes; a copy of the chart whose channel route
# retries on `reset` or twice, or whose peer cluster has no max_connection_duration or no max_connections,
# fails, naming the render; in a rendered channel-mode manifest, a planted `5xx`, a dropped or too large
# num_retries, a too long duration, a max_connections of 128, 1024 or 0, or a TLS to the entry that is not
# 1.3 only fails, and a render in a direct mode is not checked; a trust-list tunnel route that ends the
# tunnel, targets another cluster, rewrites, matches no or more than one exact authority, is of the default
# priority, or whose high-priority pool is not capped fails on a zone gateway, and so does a tunnel port
# that admits more or other than one caller at the mesh layer or at the network layer (by the number, a
# container port's name, a range, a rule or a policy of any selector), whose policies cannot be read, or has no policy; one that does not end the tunnel, ends it at the TSPA's API Service or port, at a cluster of
# two endpoints, without the allow list, or matches two authorities fails on an entry behind the channel,
# whose listener must accept TLS 1.3 only; a tunnel route outside the channel modes fails; both
# directions' Connector gateways and both entries behind the channel of the composition pass. The composition's three-part sibling of another chart (the Participant) is left out,
# and a sibling naming a chart that does not exist fails the check and render_composition of
# scripts/ci/render-zones.sh. Every input is written to a temporary directory.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
check=$here/check-channel-route.sh
chart=$root/deployment/helm/connector-gateway
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

command -v helm >/dev/null || { echo 'helm is not on PATH - the cases need it' >&2; exit 1; }
python3 -c 'import yaml' 2>/dev/null || { echo 'python3 needs PyYAML - the cases need it' >&2; exit 1; }

failures=0
fail() { # case detail
  echo "FAIL  $1 ($2)"
  sed 's/^/        /' "$work/log"
  failures=$((failures + 1))
}
# expect <case> <want-exit> <grep pattern the output must hold> <check argument...>
expect() {
  local name=$1 want=$2 pattern=$3 got
  shift 3
  if "$check" "$@" >"$work/log" 2>&1; then got=0; else got=$?; fi
  if [ "$got" != "$want" ]; then fail "$name" "exit $got, want $want"
  elif ! grep -qE -- "$pattern" "$work/log"; then fail "$name" "the output does not match /$pattern/"
  else echo "ok    $name"; fi
}
# mutate <file> <python expression on s>: rewrite a file's text
mutate() {
  python3 - "$1" "$2" <<'PY'
import sys
p, expr = sys.argv[1], sys.argv[2]
s = open(p).read()
t = eval(expr, {"s": s})
if t == s:
    sys.exit(f"the test changed nothing in {p}")
open(p, "w").write(t)
PY
}

# 1. The shipped chart and the composition's releases.
expect "the shipped chart passes" 0 'ci/channel-values.yaml: channel mode, retry_on, num_retries, max_connection_duration, max_connections, TLS 1.3 and the tunnel route and its one caller hold'
# Both directions' Connector gateways: zone A's (A -> B, with the trust-list tunnel) and zone B's (B -> A)
# in the channel mode pass; the entries behind the channel (zone A's for B -> A, reading through the
# tunnel, and zone B's for A -> B, ending it) pass as such.
for line in 'composition/zone-a\.ztd-connector-gateway\.yaml: channel mode, retry_on' \
  'composition/zone-b\.ztd-connector-gateway\.yaml: channel mode, retry_on, num_retries, max_connection_duration, max_connections, TLS 1.3 and the tunnel route and its one caller hold' \
  'composition/zone-a\.ztd-edge\.yaml: behind the channel, TLS 1.3 and the tunnel.s end hold' \
  'composition/zone-b\.ztd-edge\.yaml: behind the channel, TLS 1.3 and the tunnel.s end hold' \
  'ci/tunnel-values\.yaml: channel mode' 'ci/entry-tunnel-values\.yaml: behind the channel'; do
  if grep -qE -- "$line" "$work/log"; then echo "ok    the composition reports /$line/"
  else fail "the composition reports /$line/" "not in the output"; fi
done

# 2. A copy of the chart reverted to a retry on reset (the template literal, as a revert would leave it).
cp -r "$chart" "$work/reset"
mutate "$work/reset/templates/config.yaml" 's.replace("retry_on: \"connect-failure,reset-before-request\"", "retry_on: \"connect-failure,reset\"")'
expect "a chart retrying on reset fails" 1 'FAIL ci/channel-values.yaml: .*retry_on retries on reset' --chart "$work/reset"

# 2b. A copy of the chart retrying twice.
cp -r "$chart" "$work/twice"
mutate "$work/twice/templates/config.yaml" 's.replace("reset-before-request\", num_retries: 1}", "reset-before-request\", num_retries: 2}")'
expect "a chart retrying twice fails" 1 'FAIL ci/channel-values.yaml: .*num_retries is 2' --chart "$work/twice"

# 3. A copy of the chart without the connection duration.
cp -r "$chart" "$work/duration"
# shellcheck disable=SC2016 # a template literal, not a shell expansion
mutate "$work/duration/templates/config.yaml" 's.replace("{{- if $mcd }}", "{{- if false }}")'
expect "a chart without max_connection_duration fails" 1 \
  'FAIL ci/channel-values.yaml: .*peer cluster has no max_connection_duration' --chart "$work/duration"

# 3b. A copy of the chart without the connection cap (Envoy's default, 1024, would apply).
cp -r "$chart" "$work/uncapped"
# shellcheck disable=SC2016 # a template literal, not a shell expansion
mutate "$work/uncapped/templates/config.yaml" 's.replace("          circuit_breakers:\n            thresholds:\n              - {priority: DEFAULT, max_connections: {{ $v.egress.channel.maxConnections }}}\n", "")'
expect "a chart without max_connections fails" 1 \
  'FAIL ci/channel-values.yaml: .*peer cluster has no max_connections' --chart "$work/uncapped"

# 4. Rendered manifests.
helm template ztd-connector-gateway "$chart" -n ztd-data -f "$chart/ci/values.yaml" -f "$chart/ci/channel-values.yaml" >"$work/channel.yaml"
expect "the channel render passes" 0 'channel: channel mode' --manifest channel "$work/channel.yaml"
cp "$work/channel.yaml" "$work/5xx.yaml"
mutate "$work/5xx.yaml" 's.replace("connect-failure,reset-before-request", "connect-failure,reset-before-request,5xx")'
expect "a planted 5xx retry fails" 1 'FAIL planted: .*retries on 5xx' --manifest planted "$work/5xx.yaml"
cp "$work/channel.yaml" "$work/long.yaml"
mutate "$work/long.yaml" 's.replace("max_connection_duration: 840s", "max_connection_duration: 900s")'
expect "a duration of 900 s fails" 1 "FAIL planted: .*max_connection_duration 900s is not below 870s" --manifest planted "$work/long.yaml"
cp "$work/channel.yaml" "$work/nonum.yaml"
mutate "$work/nonum.yaml" 's.replace(", num_retries: 1}", "}")'
expect "a retry policy without num_retries fails" 1 'FAIL planted: .*has no num_retries' --manifest planted "$work/nonum.yaml"
cp "$work/channel.yaml" "$work/three.yaml"
mutate "$work/three.yaml" 's.replace("num_retries: 1}", "num_retries: 3}")'
expect "a planted num_retries of 3 fails" 1 'FAIL planted: .*num_retries is 3' --manifest planted "$work/three.yaml"
for n in 128 1024 0; do
  cp "$work/channel.yaml" "$work/cap$n.yaml"
  mutate "$work/cap$n.yaml" "s.replace('max_connections: 100}', 'max_connections: $n}')"
  expect "a planted max_connections of $n fails" 1 "FAIL planted: .*max_connections is $n;" --manifest planted "$work/cap$n.yaml"
done
cp "$work/channel.yaml" "$work/high.yaml"
mutate "$work/high.yaml" 's.replace("priority: DEFAULT, max_connections", "priority: HIGH, max_connections")'
expect "a cap of the high priority only fails" 1 'FAIL planted: .*no max_connections of the default priority' --manifest planted "$work/high.yaml"
cp "$work/channel.yaml" "$work/tls12.yaml"
mutate "$work/tls12.yaml" 's.replace(", tls_maximum_protocol_version: TLSv1_3}", "}")'
expect "a channel-mode TLS without a 1.3 maximum fails" 1 "FAIL planted: .*not TLS 1.3 only .*maximum None" --manifest planted "$work/tls12.yaml"

# 4b. The trust-list tunnel on the zone gateway (ci/tunnel-values.yaml), one fault each.
helm template ztd-connector-gateway "$chart" -n ztd-data -f "$chart/ci/values.yaml" -f "$chart/ci/tunnel-values.yaml" >"$work/tunnel.yaml"
expect "the tunnel render passes" 0 'tunnel: channel mode, .*the tunnel route and its one caller hold' --manifest tunnel "$work/tunnel.yaml"
plant() { # <case> <file> <python expression on s> <pattern>
  cp "$work/$2.yaml" "$work/planted.yaml"
  mutate "$work/planted.yaml" "$3"
  expect "$1" 1 "FAIL planted: .*$4" --manifest planted "$work/planted.yaml"
}
plant "a zone gateway's tunnel route that ends the tunnel fails" tunnel \
  's.replace("route: {cluster: peer, timeout: 0s, priority: HIGH}", "route: {cluster: peer, timeout: 0s, priority: HIGH, upgrade_configs: [{upgrade_type: CONNECT, connect_config: {}}]}")' \
  'ends the tunnel \(connect_config\)'
plant "a zone gateway's tunnel route to another cluster fails" tunnel \
  's.replace("route: {cluster: peer, timeout: 0s, priority: HIGH}", "route: {cluster: other, timeout: 0s, priority: HIGH}")' "targets 'other', not peer"
plant "a zone gateway's tunnel route that rewrites the authority fails" tunnel \
  's.replace("route: {cluster: peer, timeout: 0s, priority: HIGH}", "route: {cluster: peer, timeout: 0s, priority: HIGH, host_rewrite_literal: other.example}")' \
  'rewrites \(host_rewrite_literal\)'
plant "a zone gateway's tunnel route for two authorities fails" tunnel \
  's.replace("headers: [{name: \":authority\", string_match: {exact: \"tspa.example:443\"}}]", "headers: [{name: \":authority\", string_match: {exact: \"tspa.example:443\"}}, {name: \":authority\", string_match: {exact: \"other.example:443\"}}]")' \
  'does not match exactly one authority'
plant "a zone gateway's tunnel route for an authority prefix fails" tunnel \
  's.replace("string_match: {exact: \"tspa.example:443\"}", "string_match: {prefix: \"tspa\"}")' 'does not match exactly one authority'
plant "a zone gateway's tunnel route for any authority fails" tunnel \
  's.replace("headers: [{name: \":authority\", string_match: {exact: \"tspa.example:443\"}}]", "headers: []")' 'does not match exactly one authority'
plant "a zone gateway's tunnel route of the default priority fails" tunnel \
  's.replace("route: {cluster: peer, timeout: 0s, priority: HIGH}", "route: {cluster: peer, timeout: 0s}")' \
  "is not of the high priority \\(DEFAULT\\)"
plant "a zone gateway without a cap on the tunnels' pool fails" tunnel \
  's.replace("              - {priority: HIGH, max_connections: 1}\n", "")' 'no max_connections of the high priority'
plant "a tunnel route outside the channel modes fails" tunnel \
  's.replace("ztd.facis.io/connector-mode: channel", "ztd.facis.io/connector-mode: direct")' 'outside the channel modes'

# 4b'. The tunnel port's one caller (the zone's entry), at the mesh layer and at the network layer: a second
# principal, any principal, a namespace instead of a principal, every pod of the namespace, another
# namespace's pods, an address range, a rule of another policy that covers the port (the application
# callers' rule naming it, or a rule without ports), and the tunnel's policies gone, each fail.
plant "a second principal on the tunnel port fails" tunnel \
  's.replace("principals: [\"kind.facis-ztd.local/ns/ztd-data/sa/ztd-edge\"]", "principals: [\"kind.facis-ztd.local/ns/ztd-data/sa/ztd-edge\", \"kind.facis-ztd.local/ns/ztd-data/sa/backend\"]")' \
  'AuthorizationPolicy ztd-connector-gateway-tunnel does not admit one caller to the tunnel port 8081'
plant "any principal on the tunnel port fails" tunnel \
  's.replace("principals: [\"kind.facis-ztd.local/ns/ztd-data/sa/ztd-edge\"]", "principals: [\"*\"]")' \
  'AuthorizationPolicy ztd-connector-gateway-tunnel does not admit one caller to the tunnel port 8081'
plant "a principal of another namespace on the tunnel port fails" tunnel \
  's.replace("principals: [\"kind.facis-ztd.local/ns/ztd-data/sa/ztd-edge\"]", "principals: [\"kind.facis-ztd.local/ns/other/sa/ztd-edge\"]")' \
  'AuthorizationPolicy ztd-connector-gateway-tunnel does not admit one caller to the tunnel port 8081'
plant "a namespace instead of a principal on the tunnel port fails" tunnel \
  's.replace("principals: [\"kind.facis-ztd.local/ns/ztd-data/sa/ztd-edge\"]", "namespaces: [\"ztd-data\"]")' \
  'AuthorizationPolicy ztd-connector-gateway-tunnel does not admit one caller to the tunnel port 8081'
plant "the application callers' rule naming the tunnel port fails" tunnel \
  's.replace("- operation: {ports: [\"8080\"]}", "- operation: {ports: [\"8080\", \"8081\"]}")' \
  '2 AuthorizationPolicy rules cover the tunnel port 8081 .*ztd-connector-gateway-callers'
plant "a mesh rule without ports beside the tunnel's fails" tunnel \
  's.replace("      to:\n        - operation: {ports: [\"8080\"]}\n", "")' \
  '2 AuthorizationPolicy rules cover the tunnel port 8081 .*ztd-connector-gateway-callers'
plant "every pod of the namespace on the tunnel port fails" tunnel \
  's.replace("- from: [{podSelector: {matchLabels: {\"app.kubernetes.io/name\":\"ztd-edge\"}}}]", "- from: [{podSelector: {}}]")' \
  'NetworkPolicy ztd-connector-gateway-tunnel does not admit one caller to the tunnel port 8081'
plant "a second pod selector on the tunnel port fails" tunnel \
  's.replace("- from: [{podSelector: {matchLabels: {\"app.kubernetes.io/name\":\"ztd-edge\"}}}]", "- from: [{podSelector: {matchLabels: {\"app.kubernetes.io/name\":\"ztd-edge\"}}}, {podSelector: {matchLabels: {\"app.kubernetes.io/name\":\"backend\"}}}]")' \
  'NetworkPolicy ztd-connector-gateway-tunnel does not admit one caller to the tunnel port 8081'
plant "another namespace's pods on the tunnel port fail" tunnel \
  's.replace("- from: [{podSelector: {matchLabels: {\"app.kubernetes.io/name\":\"ztd-edge\"}}}]", "- from: [{namespaceSelector: {}, podSelector: {matchLabels: {\"app.kubernetes.io/name\":\"ztd-edge\"}}}]")' \
  'NetworkPolicy ztd-connector-gateway-tunnel does not admit one caller to the tunnel port 8081'
plant "an address range on the tunnel port fails" tunnel \
  's.replace("- from: [{podSelector: {matchLabels: {\"app.kubernetes.io/name\":\"ztd-edge\"}}}]", "- from: [{ipBlock: {cidr: 10.0.0.0/8}}]")' \
  'NetworkPolicy ztd-connector-gateway-tunnel does not admit one caller to the tunnel port 8081'
plant "a network rule without ports beside the tunnel's fails" tunnel \
  's.replace("      ports: [{protocol: TCP, port: 8081}]\n", "      ports: [{protocol: TCP, port: 8081}]\n    - from: [{podSelector: {matchLabels: {\"app.kubernetes.io/name\":\"backend\"}}}]\n")' \
  '2 NetworkPolicy ingress rules cover the tunnel port 8081'

# 4b''. Every way a rule can cover the port, and what cannot be read. At the network layer: the port by its
# container port's name (in the tunnel's policy and in the application callers'), a range that holds it, a
# range given with a decimal string at either end, a name that no container port carries, a range from a
# name or to no number, a port entry that is not a mapping, ports or an ingress that are not a list; and the one rule naming the port by its name or
# over UDP. At the mesh layer: an operation with notPorts only, the number unquoted or with a leading
# zero or a space, a port that is not a number, ports, a `to` or rules that are not a list, an action in
# another case; and a second
# policy that selects the gateway by another label, selects nothing (the whole namespace) or is of another
# namespace.
second_rule() { # <case> <ports of a second rule of the tunnel's NetworkPolicy, open to every namespace> <pattern>
  plant "$1" tunnel \
    's.replace("      ports: [{protocol: TCP, port: 8081}]\n", "      ports: [{protocol: TCP, port: 8081}]\n    - from: [{namespaceSelector: {}}]\n      ports: '"$2"'\n")' "$3"
}
second_rule "a second network rule naming the tunnel port by its container port's name fails" \
  '[{protocol: TCP, port: tcp-tunnel}]' '2 NetworkPolicy ingress rules cover the tunnel port 8081'
second_rule "a second network rule of a range holding the tunnel port fails" \
  '[{protocol: TCP, port: 8000, endPort: 9000}]' '2 NetworkPolicy ingress rules cover the tunnel port 8081'
second_rule "a second network rule of a range from a decimal string fails" \
  "[{protocol: TCP, port: '8000', endPort: 9000}]" '2 NetworkPolicy ingress rules cover the tunnel port 8081'
second_rule "a second network rule of a protocol without a port fails" \
  '[{protocol: TCP}]' '2 NetworkPolicy ingress rules cover the tunnel port 8081'
second_rule "a network rule naming a port no container carries fails" \
  '[{protocol: TCP, port: no-such}]' "cannot be read for the tunnel port 8081: the port name 'no-such', which no container port"
second_rule "a network rule of a range from a name fails" \
  '[{protocol: TCP, port: http, endPort: 9000}]' 'cannot be read for the tunnel port 8081: a range that starts at a name'
second_rule "a second network rule of a range to a decimal string fails" \
  "[{protocol: TCP, port: 8000, endPort: '9000'}]" '2 NetworkPolicy ingress rules cover the tunnel port 8081'
second_rule "a network rule of a range to no number fails" \
  '[{protocol: TCP, port: 8000, endPort: x}]' 'cannot be read for the tunnel port 8081: a range without a numeric end'
second_rule "a network rule whose port entry is not a mapping fails" \
  '[8081]' 'cannot be read for the tunnel port 8081: a port entry is not a mapping'
second_rule "a network rule whose ports are not a list fails" \
  '{protocol: TCP, port: 8081}' 'cannot be read for the tunnel port 8081: its ports are not a list'
plant "the application callers' network rule naming the tunnel port by its name fails" tunnel \
  's.replace("      ports: [{protocol: TCP, port: 8080}]\n", "      ports: [{protocol: TCP, port: 8080}, {protocol: TCP, port: tcp-tunnel}]\n", 1)' \
  '2 NetworkPolicy ingress rules cover the tunnel port 8081 \(NetworkPolicy ztd-connector-gateway-callers'
plant "the tunnel's network rule naming its port by name fails" tunnel \
  's.replace("      ports: [{protocol: TCP, port: 8081}]\n", "      ports: [{protocol: TCP, port: tcp-tunnel}]\n")' \
  'NetworkPolicy ztd-connector-gateway-tunnel admits to the tunnel port 8081 by a rule of other ports too'
plant "the tunnel's network rule over UDP fails" tunnel \
  's.replace("      ports: [{protocol: TCP, port: 8081}]\n", "      ports: [{protocol: UDP, port: 8081}]\n")' \
  'NetworkPolicy ztd-connector-gateway-tunnel admits to the tunnel port 8081 by a rule of other ports too'
callers_operation() { # <case> <the operation of the application callers' mesh rule> <pattern>
  plant "$1" tunnel 's.replace("- operation: {ports: [\"8080\"]}", "- operation: '"$2"'")' "$3"
}
callers_operation "a mesh rule with notPorts only fails" '{notPorts: [\"8080\"]}' \
  '2 AuthorizationPolicy rules cover the tunnel port 8081 .*ztd-connector-gateway-callers'
callers_operation "a mesh rule naming the tunnel port unquoted fails" '{ports: [8080, 8081]}' \
  '2 AuthorizationPolicy rules cover the tunnel port 8081 .*ztd-connector-gateway-callers'
callers_operation "a mesh rule naming the tunnel port with a leading zero fails" '{ports: [\"8080\", \"08081\"]}' \
  '2 AuthorizationPolicy rules cover the tunnel port 8081 .*ztd-connector-gateway-callers'
callers_operation "a mesh rule naming the tunnel port with a space fails" '{ports: [\"8080\", \" 8081\"]}' \
  '2 AuthorizationPolicy rules cover the tunnel port 8081 .*ztd-connector-gateway-callers'
callers_operation "a mesh rule naming a port that is not a number fails" '{ports: [\"8080\", \"tcp-tunnel\"]}' \
  "AuthorizationPolicy ztd-connector-gateway-callers cannot be read for the tunnel port 8081: the port 'tcp-tunnel'"
callers_operation "a mesh rule whose ports are not a list fails" '{ports: \"8081\"}' \
  'AuthorizationPolicy ztd-connector-gateway-callers cannot be read for the tunnel port 8081: its ports are not a list'
callers_to() { # <case> <the `to` of the application callers' mesh rule> <pattern>
  plant "$1" tunnel 's.replace("      to:\n        - operation: {ports: [\"8080\"]}\n", "      to: '"$2"'\n")' "$3"
}
callers_to "a mesh rule whose to is not a list fails" '{operation: {ports: [\"8080\"]}}' \
  'AuthorizationPolicy ztd-connector-gateway-callers cannot be read for the tunnel port 8081: its .to. is not a list'
plant "a mesh policy whose rules are not a list fails" tunnel \
  's + "---\napiVersion: security.istio.io/v1\nkind: AuthorizationPolicy\nmetadata: {name: second, namespace: ztd-data}\nspec:\n  rules: {from: [{source: {namespaces: [other]}}]}\n"' \
  'AuthorizationPolicy second cannot be read: its rules are not a list'
plant "a network policy whose ingress is not a list fails" tunnel \
  's + "---\napiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata: {name: second, namespace: ztd-data}\nspec:\n  podSelector: {}\n  ingress: {from: [{namespaceSelector: {}}]}\n"' \
  'NetworkPolicy second cannot be read: its ingress is not a list'
second_policy() { # <case> <namespace> <a line of the spec> <pattern>
  plant "$1" tunnel \
    's + "---\napiVersion: security.istio.io/v1\nkind: AuthorizationPolicy\nmetadata: {name: second, namespace: '"$2"'}\nspec:\n  '"$3"'\n  rules:\n    - from: [{source: {namespaces: [other]}}]\n      to: [{operation: {ports: [\"8081\"]}}]\n"' "$4"
}
second_policy "a mesh policy selecting the gateway by another label fails" ztd-data \
  'selector: {matchLabels: {app.kubernetes.io/component: connector-gateway}}' \
  '2 AuthorizationPolicy rules cover the tunnel port 8081 .*AuthorizationPolicy second'
second_policy "a mesh policy of the whole namespace fails" ztd-data 'action: ALLOW' \
  '2 AuthorizationPolicy rules cover the tunnel port 8081 .*AuthorizationPolicy second'
second_policy "a mesh policy of another namespace fails" istio-system 'action: ALLOW' \
  '2 AuthorizationPolicy rules cover the tunnel port 8081 .*AuthorizationPolicy second'
second_policy "a mesh policy whose action is in another case fails" ztd-data 'action: allow' \
  "AuthorizationPolicy second cannot be read: its action is 'allow'"
plant "a network policy of every pod covering the tunnel port fails" tunnel \
  's + "---\napiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata: {name: second, namespace: ztd-data}\nspec:\n  podSelector: {}\n  policyTypes: [Ingress]\n  ingress:\n    - from: [{namespaceSelector: {}}]\n      ports: [{protocol: TCP, port: 8081}]\n"' \
  '2 NetworkPolicy ingress rules cover the tunnel port 8081 .*NetworkPolicy second'
python3 - "$work/tunnel.yaml" "$work/no-policies.yaml" <<'PY'
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
kept = [d for d in docs if not (d["kind"] in ("NetworkPolicy", "AuthorizationPolicy") and d["metadata"]["name"].endswith("-tunnel"))]
if len(docs) - len(kept) != 2:
    sys.exit("the test did not find the tunnel's two policies")
yaml.safe_dump_all(kept, open(sys.argv[2], "w"), sort_keys=False)
PY
expect "a tunnel port without its network policy fails" 1 'FAIL planted: .*0 NetworkPolicy ingress rules cover the tunnel port 8081 \(none\)' \
  --manifest planted "$work/no-policies.yaml"
expect "a tunnel port without its mesh policy fails" 1 'FAIL planted: .*0 AuthorizationPolicy rules cover the tunnel port 8081 \(none\)' \
  --manifest planted "$work/no-policies.yaml"

# 4c. The end of the tunnel on the entry behind the channel (ci/entry-tunnel-values.yaml), one fault each.
helm template ztd-connector-gateway "$chart" -n ztd-data -f "$chart/ci/values.yaml" -f "$chart/ci/entry-tunnel-values.yaml" >"$work/entry.yaml"
expect "the entry's tunnel render passes" 0 'entry: behind the channel, TLS 1.3 and the tunnel.s end hold' --manifest entry "$work/entry.yaml"
plant "an entry's tunnel route that does not end the tunnel fails" entry \
  's.replace("upgrade_configs: [{upgrade_type: CONNECT, connect_config: {}}]", "upgrade_configs: [{upgrade_type: CONNECT}]")' \
  'does not end the tunnel \(no connect_config\)'
plant "an entry's tunnel ending at the TSPA's API Service fails" entry \
  's.replace("tspa-public.ztd-train.svc.cluster.local", "tspa.ztd-train.svc.cluster.local")' "ends at the TSPA's API"
plant "an entry's tunnel ending on the TSPA's API port fails" entry \
  's.replace("tspa-public.ztd-train.svc.cluster.local\", port_value: 443", "tspa-public.ztd-train.svc.cluster.local\", port_value: 16003")' \
  "ends at the TSPA's API"
plant "an entry's tunnel ending at a cluster of two endpoints fails" entry \
  's.replace("                  - endpoint: {address: {socket_address: {address: \"tspa-public.ztd-train.svc.cluster.local\", port_value: 443}}}\n", "                  - endpoint: {address: {socket_address: {address: \"tspa-public.ztd-train.svc.cluster.local\", port_value: 443}}}\n                  - endpoint: {address: {socket_address: {address: \"other.example\", port_value: 443}}}\n")' \
  'no fixed cluster of one endpoint'
plant "an entry's tunnel without the allow list's check fails" entry \
  's.replace("- name: envoy.filters.http.ext_authz", "- name: envoy.filters.http.other")' 'without the allow list'
plant "an entry's tunnel without a required client certificate fails" entry \
  's.replace("require_client_certificate: true", "require_client_certificate: false")' 'without the allow list'
plant "an entry's tunnel route for two authorities fails" entry \
  's.replace("headers: [{name: \":authority\", string_match: {exact: \"tspa.example:443\"}}]", "headers: [{name: \":authority\", string_match: {exact: \"tspa.example:443\"}}, {name: \":authority\", string_match: {exact: \"other.example:443\"}}]")' \
  'does not match exactly one authority'
plant "an entry behind the channel accepting TLS 1.2 fails" entry \
  's.replace("tls_params: {tls_minimum_protocol_version: TLSv1_3}", "tls_params: {tls_minimum_protocol_version: TLSv1_2}")' \
  'accepts TLS below 1.3 behind the channel'

helm template ztd-connector-gateway "$chart" -n ztd-data -f "$chart/ci/values.yaml" >"$work/direct.yaml"
expect "a direct-mode render is not checked" 0 'direct: not in the channel mode' --manifest direct "$work/direct.yaml"
expect "a missing argument is refused" 2 'usage' --manifest

# 4. The composition's siblings. The Participant (zone-b.application-service.ztd-participant.yaml) is not
# a Connector gateway and is not rendered with this chart. A sibling naming a chart that does not exist
# stops both this check and the composed render: a copy of the two scripts in a temporary repository
# whose composition folder holds such a sibling (its charts link to this repository's).
expect "a sibling of another chart is left out" 0 'composition/zone-b\.ztd-edge\.yaml: behind the channel'
if grep -q 'application-service' "$work/log"; then fail "a sibling of another chart is left out" "the Participant was rendered as a Connector gateway"; fi
fake=$work/repo
mkdir -p "$fake/scripts/ci" "$fake/deployment/helm"
cp "$here/check-channel-route.sh" "$here/render-zones.sh" "$fake/scripts/ci/"
ln -s "$chart" "$fake/deployment/helm/connector-gateway"
mkdir -p "$fake/deployment/helm/ztd/ci"
cp -r "$root/deployment/helm/ztd/ci/composition" "$fake/deployment/helm/ztd/ci/"
cp "$fake/deployment/helm/ztd/ci/composition/zone-b.ztd-edge.yaml" "$fake/deployment/helm/ztd/ci/composition/zone-b.no-such-chart.ztd-edge.yaml"
check=$fake/scripts/ci/check-channel-route.sh
expect "a sibling naming a chart that does not exist fails the check" 1 \
  'FAIL .*zone-b\.no-such-chart\.ztd-edge\.yaml: names the chart no-such-chart, but deployment/helm/no-such-chart does not exist'
check=$here/check-channel-route.sh
# shellcheck source=scripts/ci/render-zones.sh
. "$here/render-zones.sh"
mkdir -p "$work/bogus"
cp "$root/deployment/helm/ztd/ci/composition/zone-b.yaml" "$root/deployment/helm/ztd/ci/composition/zone-b.ztd-edge.yaml" "$work/bogus/"
cp "$work/bogus/zone-b.ztd-edge.yaml" "$work/bogus/zone-b.no-such-chart.ztd-edge.yaml"
if render_composition "$root" "$work/bogus/zone-b.yaml" "$work/bogus/out" >"$work/log" 2>&1; then
  fail "a sibling naming a chart that does not exist fails render_composition" "it rendered"
elif [[ "$render_error" != *"names the chart no-such-chart, but deployment/helm/no-such-chart does not exist"* ]]; then
  echo "$render_error" >"$work/log"; fail "a sibling naming a chart that does not exist fails render_composition" "another error"
else
  echo "ok    a sibling naming a chart that does not exist fails render_composition"
fi

if [ "$failures" -gt 0 ]; then echo "$failures case(s) failed"; exit 1; fi
echo "every case passed"
