#!/usr/bin/env bash
# The channel route's retry, connection duration and connection cap (docs/atls-gateway.md, "Stream
# lifetime and retry"). In its channel mode the Connector's zone gateway (deployment/helm/connector-gateway) sends
# each request through an attested channel that is cut at the end of the peer's evidence (15 min at the
# latest). Template literals keep a request from being delivered twice or cut in flight, and no
# chart value holds them, so this check does:
#   - every retry_on in the Envoy configuration names only connect-failure and reset-before-request
#     (a retry on `reset`, after the request was sent, delivers it to the peer entry twice), and its
#     retry policy sets num_retries to 0 or 1 (one retry at most; an absent num_retries is refused, as
#     Envoy would then take its default, 1, from no line of the chart);
#   - the `peer` cluster closes its connections after max_connection_duration, at least 1 s and below
#     870 s (the channel's 15 min minus the route's 30 s);
#   - the `peer` cluster caps its connections with a circuit breaker of the default priority whose
#     max_connections is from 1 to 127 (the attested gateway accepts 128 per role; Envoy's default, 1024,
#     would apply without it), and no threshold of the cluster sets max_connections outside that range.
#   - the `peer` cluster's TLS to the entry is TLS 1.3 only (minimum and maximum TLSv1_3: Envoy's upstream
#     maximum is 1.2 unless set);
#   - a trust-list tunnel route (a connect_matcher, docs/connector.md, "The proxy") targets `peer`, does not end
#     the tunnel (no connect_config) and rewrites nothing (no host, prefix, path or regex rewrite), matches
#     exactly one authority (one :authority header matcher, exact), and takes the high priority, whose pool
#     the `peer` cluster caps with a threshold of its own (max_connections from 1 to 127): on the default
#     priority a CONNECT would take an idle connection of the application route, one attested channel;
#   - the port of a listener with a tunnel route admits one caller at both layers, and no rule of the render
#     admits another: over every NetworkPolicy of the render, exactly one ingress rule covers that port (a
#     rule without ports covers it), and it names that port alone and one `from`, a pod selector with labels
#     in the gateway's namespace (no namespaceSelector, no ipBlock, not every pod); over every ALLOW
#     AuthorizationPolicy, exactly one rule covers that port (a rule without ports covers it), and it names
#     that port alone and one source of one exact principal, <trust domain>/ns/<namespace>/sa/<account>.
# An entry behind the channel (a policy annotated ztd.facis.io/connector-mode: behind-channel) is checked too:
#   - its listener accepts TLS 1.3 only (minimum TLSv1_3);
#   - a tunnel route ends the tunnel (connect_config) at one fixed cluster of one endpoint, which is neither
#     the TSPA's API Service (tspa, tspa-service) nor its API port (16003), matches exactly one authority,
#     and is rendered only with the allow list on (a required client certificate and the ext_authz check).
# A tunnel route in a render of neither mode fails: outside the channel the read would leave it.
# Renders the chart with ci/values.yaml and with each ci/<variant>-values.yaml layered on it, as
# scripts/ci/check-charts.sh does, and each Connector gateway release of the attested-channel
# composition (deployment/helm/ztd/ci/composition/: the siblings of each composition zone that
# composition_releases of scripts/ci/render-zones.sh names as connector-gateway, the two-part
# <zone>.<release>.yaml or <zone>.connector-gateway.<release>.yaml; a sibling of another chart, such as
# <zone>.application-service.<release>.yaml, is not a Connector gateway and is left out, and a sibling
# naming a chart that does not exist fails), and checks every render in the channel mode (a policy
# annotated ztd.facis.io/connector-mode: channel) and behind the channel. Fails when no render is in the
# channel mode.
#
#   scripts/ci/check-channel-route.sh [--chart DIR]
#       the renders of DIR (default deployment/helm/connector-gateway); one line per render
#   scripts/ci/check-channel-route.sh --manifest <label> <rendered-file>...
#       check rendered manifests as they stand, named <label> in the report (the test uses it)
#
# Exit status: 0 when every render holds all of these, 1 when one does not, a render fails or no
# render is in the channel mode, 2 for a bad argument. Needs helm and python3 with PyYAML.
set -uo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
chart=$root/deployment/helm/connector-gateway
# shellcheck source=scripts/ci/render-zones.sh
. "$root/scripts/ci/render-zones.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# scan <label> <file>...: "<label>: channel mode, ...", "<label>: behind the channel, ..." or "<label>: not
# in the channel mode" on success, one FAIL line per finding otherwise; exit 0 for a channel-mode render,
# 4 for one behind the channel, 3 for any other, 1 for a finding.
scan() {
  python3 - "$@" <<'PY'
import re, sys, yaml
label, files = sys.argv[1], sys.argv[2:]
ALLOWED = {"connect-failure", "reset-before-request"}
LIMIT = 870
MAX_CONNECTIONS = 127
TSPA_API = {"tspa", "tspa-service"}
TSPA_API_PORT = 16003
REWRITES = ("host_rewrite_literal", "host_rewrite_header", "host_rewrite_path_regex", "auto_host_rewrite",
            "prefix_rewrite", "regex_rewrite", "path_rewrite_policy")
docs = []
for f in files:
    docs += [d for d in yaml.safe_load_all(open(f)) if isinstance(d, dict)]
modes = {((d.get("metadata") or {}).get("annotations") or {}).get("ztd.facis.io/connector-mode") for d in docs}
channel, behind = "channel" in modes, "behind-channel" in modes
found = []
configs = []
for d in docs:
    if d.get("kind") != "ConfigMap":
        continue
    for key, text in (d.get("data") or {}).items():
        if key.endswith(".yaml") and "static_resources" in str(text):
            configs.append((f"ConfigMap {d['metadata'].get('name')} {key}", yaml.safe_load(text)))

def managers(cfg):
    """(listener name, its transport socket, the http_connection_manager config) of every listener."""
    for l in (((cfg or {}).get("static_resources") or {}).get("listeners") or []):
        for chain in (l.get("filter_chains") or []):
            for flt in (chain.get("filters") or []):
                if flt.get("name") == "envoy.filters.network.http_connection_manager":
                    yield l.get("name"), chain.get("transport_socket"), flt.get("typed_config") or {}

def tunnel_ports(cfg):
    """The ports of the listeners that carry a tunnel route."""
    with_route = {name for name, _ in tunnel_routes(cfg)}
    return sorted({((l.get("address") or {}).get("socket_address") or {}).get("port_value")
                   for l in (((cfg or {}).get("static_resources") or {}).get("listeners") or [])
                   if l.get("name") in with_route}, key=str)

def tunnel_callers(where, port):
    """One caller of the tunnel port at the network layer and one at the mesh layer, none besides."""
    def name(d):
        return f"{d.get('kind')} {(d.get('metadata') or {}).get('name')}"
    net = []
    for d in docs:
        if d.get("kind") != "NetworkPolicy":
            continue
        for r in ((d.get("spec") or {}).get("ingress") or []):
            ports = (r or {}).get("ports") or []
            covers = not ports or any(
                isinstance(q, dict) and (q.get("port") is None or str(q.get("port")) == str(port)
                                         or (isinstance(q.get("port"), int) and isinstance(q.get("endPort"), int)
                                             and q["port"] <= port <= q["endPort"]))
                for q in ports)
            if covers:
                net.append((d, r or {}))
    if len(net) != 1:
        found.append(f"{where}: {len(net)} NetworkPolicy ingress rules cover the tunnel port {port} "
                     f"({', '.join(name(d) for d, _ in net) or 'none'}); exactly one admits its one caller")
    for d, r in net:
        ports, peers = r.get("ports") or [], r.get("from") or []
        if len(ports) != 1 or str(ports[0].get("port")) != str(port) or "endPort" in ports[0]:
            found.append(f"{where}: {name(d)} admits to the tunnel port {port} by a rule of other ports too")
        sel = peers[0].get("podSelector") if len(peers) == 1 and isinstance(peers[0], dict) else None
        if (len(peers) != 1 or set(peers[0]) != {"podSelector"} or not isinstance(sel, dict)
                or set(sel) != {"matchLabels"} or not sel["matchLabels"]):
            found.append(f"{where}: {name(d)} does not admit one caller to the tunnel port {port}: its `from` "
                         f"is not one pod selector with labels ({peers!r})")
    mesh = []
    for d in docs:
        if d.get("kind") != "AuthorizationPolicy" or (d.get("spec") or {}).get("action", "ALLOW") != "ALLOW":
            continue
        for r in ((d.get("spec") or {}).get("rules") or []):
            ops = [(t or {}).get("operation") or {} for t in ((r or {}).get("to") or [])]
            if not ops or any(not o.get("ports") or str(port) in map(str, o["ports"]) for o in ops):
                mesh.append((d, r or {}))
    if len(mesh) != 1:
        found.append(f"{where}: {len(mesh)} AuthorizationPolicy rules cover the tunnel port {port} "
                     f"({', '.join(name(d) for d, _ in mesh) or 'none'}); exactly one admits its one caller")
    for d, r in mesh:
        ns = (d.get("metadata") or {}).get("namespace", "")
        ops = [(t or {}).get("operation") or {} for t in (r.get("to") or [])]
        if len(ops) != 1 or set(ops[0]) != {"ports"} or list(map(str, ops[0]["ports"])) != [str(port)]:
            found.append(f"{where}: {name(d)} admits to the tunnel port {port} by a rule of other ports or fields too")
        srcs = r.get("from") or []
        src = (srcs[0].get("source") or {}) if len(srcs) == 1 and isinstance(srcs[0], dict) else {}
        pr = src.get("principals") or []
        if (len(srcs) != 1 or set(src) != {"principals"} or len(pr) != 1 or "when" in r
                or not re.fullmatch(r"[a-z0-9.-]+/ns/%s/sa/[a-z0-9]([a-z0-9-]*[a-z0-9])?" % re.escape(ns), str(pr[0]))):
            found.append(f"{where}: {name(d)} does not admit one caller to the tunnel port {port}: its source "
                         f"is not one exact principal of the namespace ({srcs!r})")

def tunnel_routes(cfg):
    for name, _, hcm in managers(cfg):
        for vh in (((hcm.get("route_config") or {}).get("virtual_hosts")) or []):
            for r in (vh.get("routes") or []):
                if isinstance(r, dict) and "connect_matcher" in (r.get("match") or {}):
                    yield name, r

def authority(where, listener, r):
    hs = (r.get("match") or {}).get("headers") or []
    exact = [h for h in hs if isinstance(h, dict) and h.get("name") == ":authority"
             and isinstance((h.get("string_match") or {}).get("exact"), str) and len(h["string_match"]) == 1]
    if len(hs) != 1 or len(exact) != 1 or not re.fullmatch(r"[a-z0-9.-]+:[0-9]+", exact[0]["string_match"]["exact"]):
        found.append(f"{where}: the tunnel route of listener {listener} does not match exactly one authority "
                     "(one :authority header, exact host:port)")

def connect_config(r):
    return any(isinstance(u, dict) and u.get("upgrade_type") == "CONNECT" and "connect_config" in u
               for u in ((r.get("route") or {}).get("upgrade_configs") or []))

def tls_params(sock):
    tc = ((sock or {}).get("typed_config") or {})
    return ((tc.get("common_tls_context") or {}).get("tls_params") or {})

if not (channel or behind):
    for where, cfg in configs:
        for listener, _ in tunnel_routes(cfg):
            found.append(f"{where}: a tunnel route on listener {listener} outside the channel modes: the read "
                         "would leave the attested channel")
    for f in found:
        print(f"FAIL {label}: {f}")
    if found:
        sys.exit(1)
    print(f"{label}: not in the channel mode")
    sys.exit(3)
if not configs:
    found.append("no Envoy configuration in the render")

if behind:
    for where, cfg in configs:
        clusters = {c.get("name"): c for c in (((cfg or {}).get("static_resources") or {}).get("clusters") or [])}
        for listener, sock, hcm in managers(cfg):
            p = tls_params(sock)
            if p.get("tls_minimum_protocol_version") != "TLSv1_3":
                found.append(f"{where}: listener {listener} accepts TLS below 1.3 behind the channel "
                             f"(tls_minimum_protocol_version {p.get('tls_minimum_protocol_version')!r})")
        for listener, r in tunnel_routes(cfg):
            authority(where, listener, r)
            if not connect_config(r):
                found.append(f"{where}: the tunnel route of listener {listener} does not end the tunnel "
                             "(no connect_config): the entry would proxy to wherever the client asked")
            target = (r.get("route") or {}).get("cluster")
            c = clusters.get(target)
            eps = [lb.get("endpoint") or {} for e in (((c or {}).get("load_assignment") or {}).get("endpoints") or [])
                   for lb in (e.get("lb_endpoints") or [])]
            if not c or len(eps) != 1:
                found.append(f"{where}: the tunnel route of listener {listener} has no fixed cluster of one "
                             f"endpoint ({target!r})")
            else:
                sa = (eps[0].get("address") or {}).get("socket_address") or {}
                host = str(sa.get("address", ""))
                if host.split(".")[0] in TSPA_API or sa.get("port_value") == TSPA_API_PORT:
                    found.append(f"{where}: the tunnel route of listener {listener} ends at the TSPA's API "
                                 f"({host}:{sa.get('port_value')}): only TRAIN's public read-only entry")
            l = next((h for n, _, h in managers(cfg) if n == listener), {})
            sock = next((s for n, s, _ in managers(cfg) if n == listener), None)
            authz = any(f.get("name") == "envoy.filters.http.ext_authz" for f in (l.get("http_filters") or []))
            client = ((sock or {}).get("typed_config") or {}).get("require_client_certificate") is True
            if not (authz and client):
                found.append(f"{where}: the tunnel route of listener {listener} without the allow list (a "
                             "required client certificate and the ext_authz check)")
    for f in found:
        print(f"FAIL {label}: {f}")
    if found:
        sys.exit(1)
    print(f"{label}: behind the channel, TLS 1.3 and the tunnel's end hold")
    sys.exit(4)

def walk(node, path, out):
    if isinstance(node, dict):
        if "retry_on" in node:
            out.append((path, node))
        for k, v in node.items():
            walk(v, path + "." + k, out)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            walk(v, f"{path}[{i}]", out)

for where, cfg in configs:
    retries = []
    walk(cfg, "", retries)
    for path, policy in retries:
        extra = sorted({t.strip() for t in str(policy["retry_on"]).split(",")} - ALLOWED)
        if extra:
            found.append(f"{where}: {path.lstrip('.')}.retry_on retries on {', '.join(extra)}; only connect-failure and "
                         "reset-before-request are retried in the channel mode")
        n = policy.get("num_retries")
        if n is None:
            found.append(f"{where}: {path.lstrip('.')} has no num_retries (Envoy's default is 1); the channel "
                         "mode sets it to at most 1")
        elif isinstance(n, bool) or not isinstance(n, int) or not 0 <= n <= 1:
            found.append(f"{where}: {path.lstrip('.')}.num_retries is {n!r}; the channel mode retries at most once")
    clusters = [c for c in (((cfg or {}).get("static_resources") or {}).get("clusters") or []) if c.get("name") == "peer"]
    if not clusters:
        found.append(f"{where}: no peer cluster")
    for c in clusters:
        opts = (((c.get("typed_extension_protocol_options") or {})
                 .get("envoy.extensions.upstreams.http.v3.HttpProtocolOptions") or {})
                .get("common_http_protocol_options") or {})
        mcd = opts.get("max_connection_duration")
        m = re.fullmatch(r"([0-9]+)s", str(mcd)) if mcd is not None else None
        if not m:
            found.append(f"{where}: the peer cluster has no max_connection_duration in seconds ({mcd!r})")
        elif not 1 <= int(m.group(1)) < LIMIT:
            found.append(f"{where}: the peer cluster's max_connection_duration {mcd} is not below {LIMIT}s "
                         "(the channel's 15 min minus the route's 30 s)")
        thresholds = (c.get("circuit_breakers") or {}).get("thresholds") or []
        if not isinstance(thresholds, list):
            thresholds = []
        capped = bad = False
        for t in thresholds:
            if not isinstance(t, dict) or "max_connections" not in t:
                continue
            n = t["max_connections"]
            if isinstance(n, bool) or not isinstance(n, int) or not 1 <= n <= MAX_CONNECTIONS:
                bad = True
                found.append(f"{where}: the peer cluster's max_connections is {n!r}; the channel mode caps it from 1 "
                             f"to {MAX_CONNECTIONS} (the attested gateway accepts 128 connections per role)")
            elif t.get("priority", "DEFAULT") == "DEFAULT":
                capped = True
        if not capped and not bad:
            found.append(f"{where}: the peer cluster has no max_connections of the default priority (Envoy's "
                         f"default is 1024); the channel mode caps it from 1 to {MAX_CONNECTIONS}")
        p = tls_params(c.get("transport_socket"))
        if p.get("tls_minimum_protocol_version") != "TLSv1_3" or p.get("tls_maximum_protocol_version") != "TLSv1_3":
            found.append(f"{where}: the peer cluster's TLS to the entry is not TLS 1.3 only (minimum "
                         f"{p.get('tls_minimum_protocol_version')!r}, maximum {p.get('tls_maximum_protocol_version')!r})")
    for listener, r in tunnel_routes(cfg):
        authority(where, listener, r)
        route = r.get("route") or {}
        if route.get("cluster") != "peer":
            found.append(f"{where}: the tunnel route of listener {listener} targets {route.get('cluster')!r}, not peer")
        if connect_config(r):
            found.append(f"{where}: the tunnel route of listener {listener} ends the tunnel (connect_config): the "
                         "zone gateway carries it to the peer entry unchanged")
        rw = [k for k in REWRITES if k in route]
        if rw:
            found.append(f"{where}: the tunnel route of listener {listener} rewrites ({', '.join(rw)})")
        if route.get("priority") != "HIGH":
            found.append(f"{where}: the tunnel route of listener {listener} is not of the high priority "
                         f"({route.get('priority', 'DEFAULT')}): it shares the application route's connections")
        else:
            high = [t for c in clusters for t in (((c.get("circuit_breakers") or {}).get("thresholds")) or [])
                    if isinstance(t, dict) and t.get("priority") == "HIGH"]
            if not any(isinstance(t.get("max_connections"), int) and not isinstance(t.get("max_connections"), bool)
                       and 1 <= t["max_connections"] <= MAX_CONNECTIONS for t in high):
                found.append(f"{where}: the peer cluster has no max_connections of the high priority, the tunnels' "
                             f"pool (Envoy's default is 1024); the channel mode caps it from 1 to {MAX_CONNECTIONS}")
    for port in tunnel_ports(cfg):
        if isinstance(port, bool) or not isinstance(port, int):
            found.append(f"{where}: a tunnel listener without a port ({port!r})")
        else:
            tunnel_callers(where, port)
for f in found:
    print(f"FAIL {label}: {f}")
if found:
    sys.exit(1)
print(f"{label}: channel mode, retry_on, num_retries, max_connection_duration, max_connections, TLS 1.3 and "
      "the tunnel route and its one caller hold")
PY
}

if [ "${1:-}" = --manifest ]; then
  [ $# -ge 3 ] || { echo "usage: $0 --manifest <label> <rendered-file>..." >&2; exit 2; }
  shift
  scan "$@"; rc=$?
  case $rc in 3|4) rc=0;; esac
  exit "$rc"
fi
if [ "${1:-}" = --chart ]; then
  if [ $# -ne 2 ] || [ ! -d "$2" ]; then echo "usage: $0 [--chart DIR]" >&2; exit 2; fi
  chart=$(cd "$2" && pwd)
elif [ $# -gt 0 ]; then
  echo "usage: $0 [--chart DIR] | --manifest <label> <rendered-file>..." >&2; exit 2
fi

status=0 channels=0 n=0
# check <label> <helm template arguments...>
check() {
  local label=$1 rc
  shift
  n=$((n + 1))
  if ! helm template ztd-connector-gateway "$chart" -n ztd-data "$@" >"$work/$n.yaml" 2>"$work/$n.err"; then
    echo "FAIL $label: does not render: $(grep -v '^$' "$work/$n.err" | head -3 | tr '\n' ' ')"
    status=1; return
  fi
  scan "$label" "$work/$n.yaml"; rc=$?
  case $rc in 0) channels=$((channels + 1));; 3|4) ;; *) status=1;; esac
}

check "ci/values.yaml" -f "$chart/ci/values.yaml"
for f in "$chart"/ci/*-values.yaml; do
  [ -f "$f" ] || continue
  check "ci/$(basename "$f")" -f "$chart/ci/values.yaml" -f "$f"
done
# The composition's Connector gateway releases, rendered with $chart (so --chart applies to them too).
mapfile -t zones < <(composition_zones "$root/deployment/helm/ztd")
for zone in ${zones[@]+"${zones[@]}"}; do
  mapfile -t releases < <(composition_releases "$zone")
  for line in ${releases[@]+"${releases[@]}"}; do
    case $line in FAIL\ *) echo "$line"; status=1; continue;; esac
    read -r sibling_chart _ f <<<"$line"
    [ "$sibling_chart" = connector-gateway ] || continue
    check "composition/$(basename "$f")" -f "$f"
  done
done
if [ "$channels" = 0 ] && [ "$status" = 0 ]; then
  echo "FAIL no render is in the channel mode: nothing was checked"
  status=1
fi
exit "$status"
