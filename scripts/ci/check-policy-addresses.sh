#!/usr/bin/env bash
# No address in a policy (ZT-25: the policies that govern interactions in the mesh MUST NOT use an
# IP address). Renders the umbrella (deployment/helm/ztd) with every shipped zone file under
# deployment/helm/ztd/zones/ (the example excepted) and with the CI zone file
# deployment/helm/ztd/ci/values.yaml, and, for each of those whose mesh.mode is sidecar (absent
# counts as sidecar, the umbrella's default), zone-policy and ztd-openbao through
# scripts/install-zone/install.sh render with the zone facts. A zone without a mesh (ionos.yaml,
# mesh.mode none) has no mesh policies and is checked through the umbrella alone; the installer
# refuses any other mode before it renders. Then fails when any NetworkPolicy, CiliumNetworkPolicy,
# CiliumClusterwideNetworkPolicy or AuthorizationPolicy document carries a key ipBlock, ipBlocks,
# notIpBlocks, remoteIpBlocks, notRemoteIpBlocks, toCIDR, toCIDRSet, fromCIDR or fromCIDRSet, or a
# string holding an IPv4 or IPv6 address (with or without a port: 10.0.0.1:8080, [::1]:8080) or a
# CIDR, naming the zone file, the release, the policy and what it found. Only in the renders of the
# two gateway charts, connector-gateway and atls-gateway (and with --edge-manifest), two hops that
# leave the mesh are declared as EDGE lines instead of failing, and only in the exact shape those
# charts render: the egress-only CiliumNetworkPolicy annotated ztd.facis.io/connector-hop:
# gateway-to-peer (one /32 to the peer zone's entry, TCP ports, selected by service account, and by
# the egress role's label app.kubernetes.io/component: egress or by nothing else) and the
# ingress-only NetworkPolicy annotated outside-to-entry (ipBlock sources and TCP ports only); both
# carry ztd.facis.io/connector-route, and only their address fields are excused. ZT-25 governs the
# mesh; these two hops are outside it. A render in which any route policy carries
# ztd.facis.io/connector-mode (connector-gateway's channel modes: the Envoy behind or in front of the
# attested channel) has no such edge hop: nothing in it is excused but the third hop. That third hop,
# entry-to-trust-list, is an entry's lane to a TRAIN trust list published outside its cluster, declared in
# a connector-gateway render in any mode (behind the channel too) and only in this shape: the Egress-only
# NetworkPolicy <name>-trust-list without ztd.facis.io/connector-route (no Connector route: the L7 owner
# check leaves it alone), one rule, one ipBlock /32 without except, one TCP port 443, selecting exactly
# the entry's pods (the selector of the same render's entry-to-upstream policy, app.kubernetes.io/name
# <name>). The composed render of each zone of the attested-channel composition
# (deployment/helm/ztd/ci/composition/, render_composition of scripts/ci/render-zones.sh) is checked as a
# zone is, the attested gateway's release as an edge chart and each connector-gateway release beside it
# with its trust-list hop declared.
# One administrative entry is declared the same way: in the render of the scenario-hooks chart (and
# with --admin-manifest), the runner's public port admits only ORCE's egress range(s), and the two
# policies that say so carry ztd.facis.io/admin-entry: scenario-hooks. Only their address fields are
# excused, and only in the exact shape the chart renders: the NetworkPolicy's single ingress rule
# (ipBlock sources, the one TCP port 8443) and the AuthorizationPolicy's single ALLOW rule
# (source ipBlocks, operation port 8443); each block an IPv4 CIDR no wider than /16.
# The component charts the
# zone render does not cover (every chart under deployment/helm/ with a ci/values.yaml, except ztd,
# zone-policy and ztd-openbao) are scanned too, rendered with ci/values.yaml and with each
# ci/<variant>-values.yaml layered on it, as scripts/ci/check-charts.sh renders them.
#
# The non-Cilium branch of the umbrella's API lane (networkPolicy.kubeApi without Cilium, an
# ipBlock; the derogation path of a zone whose CNI is not Cilium) stays in the template: this check
# proves that no shipped zone renders it. The parked ambient host-probe address renders only with
# scripts/verify-umbrella/ambient-values.yaml, which is not a zone file and so not an input here.
#
#   scripts/ci/check-policy-addresses.sh [zone-file...]
#       the zone files given, or by default the shipped ones and the CI zone file; one line per zone
#   scripts/ci/check-policy-addresses.sh --manifest <label> <rendered-file>...
#   scripts/ci/check-policy-addresses.sh --edge-manifest <label> <rendered-file>...
#       the same, as a connector-gateway render: its edge hops may be declared
#   scripts/ci/check-policy-addresses.sh --admin-manifest <label> <rendered-file>...
#       the same, as a scenario-hooks render: its administrative entry may be declared
#       check rendered manifests as they stand, named <label> in the report (the test uses it)
#
# Exit status: 0 when no policy names an undeclared address, 1 when one does or a render fails, 2 for a bad
# argument. Needs helm, python3 with PyYAML, and what scripts/install-zone/install.sh needs.
set -uo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
umbrella=$root/deployment/helm/ztd
# shellcheck source=scripts/ci/render-zones.sh
. "$root/scripts/ci/render-zones.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# scan <label> <file>...: the policies of the rendered files; one FAIL line per finding on stdout,
# then a summary line "<n> policies" on the last line; exit 1 when anything was found.
scan() {
  python3 - "$@" <<'PY'
import ipaddress, os, re, sys, yaml
label, files = sys.argv[1], sys.argv[2:]
KINDS = {"NetworkPolicy", "CiliumNetworkPolicy", "CiliumClusterwideNetworkPolicy", "AuthorizationPolicy"}
KEYS = {"ipBlock", "ipBlocks", "notIpBlocks", "remoteIpBlocks", "notRemoteIpBlocks",
        "toCIDR", "toCIDRSet", "fromCIDR", "fromCIDRSet"}
# A run of address characters, optionally bracketed ([IPv6]) and followed by a port or a prefix;
# and, wherever it sits in a string (host:port, a prefix of hex letters, a URL), an IPv4 address.
CANDIDATE = re.compile(r"\[[0-9A-Fa-f:.]+\](?::[0-9]+)?|[0-9A-Fa-f:.]*[.:][0-9A-Fa-f:.]*(?:/[0-9]{1,3})?")
IPV4 = re.compile(r"(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?:/[0-9]{1,2})?(?![0-9]|\.[0-9])")
def readings(token):
    """The ways a token can hold an address: bracketed IPv6 (with or without a port); a CIDR as it
    stands; otherwise without the sentence dots around it and without a lone colon at either end
    (a "::" is part of an IPv6 address and stays)."""
    if token.startswith("["):
        yield token[1:token.index("]")]
        return
    if "/" in token:
        yield token
        return
    t = token.strip(".")
    if t.startswith(":") and not t.startswith("::"):
        t = t[1:]
    if t.endswith(":") and not t.endswith("::"):
        t = t[:-1]
    yield t
def parses(t):
    try:
        ipaddress.ip_network(t, strict=False) if "/" in t else ipaddress.ip_address(t)
        return True
    except ValueError:
        return False
def address(text):
    for token in CANDIDATE.findall(text):
        if not token.startswith("[") and token.count(".") < 3 and token.count(":") < 2:
            continue
        if any(parses(t) for t in readings(token)):
            return token
    for token in IPV4.findall(text):
        if parses(token):
            return token
    return None
def walk(node, path, found):
    if isinstance(node, dict):
        for k, v in node.items():
            if k in KEYS:
                found.append(f"key {k} at {path}{k}")
            if isinstance(k, str) and address(k):
                found.append(f"address {address(k)} in the key {path}{k}")
            walk(v, f"{path}{k}.", found)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            walk(v, f"{path}{i}.", found)
    elif isinstance(node, str):
        a = address(node)
        if a:
            found.append(f"address {a} at {path.rstrip('.')}")
def hop_of(d):
    if trust_list_fields(d):
        return "entry-to-trust-list"
    return ((d.get("metadata") or {}).get("annotations") or {}).get("ztd.facis.io/connector-hop")
# The selectors of the entries in the file being scanned (the podSelector of each entry-to-upstream
# policy): an entry-to-trust-list lane must select exactly one of them.
entry_selectors = []
# Never the public entry's address: this network, loopback, link-local, multicast, reserved, and the private
# ranges, where the cluster's own Service and pod addresses are (connector-gateway's gateway.trustListHop).
TRUST_LIST_NEVER = ("0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
                    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")
def trust_list_fields(d):
    """The address findings of an entry's trust-list lane (entry-to-trust-list), and only those; empty
    unless this scan declares that hop (EDGE_HOPS=1 or TRUST_LIST_HOP=1, in any mode) and the policy has
    exactly the shape connector-gateway renders for it with one address: an Egress-only NetworkPolicy
    <name>-trust-list without a Connector route, one rule to one ipBlock /32 (no except) on TCP 443,
    selecting an entry of the same render, its address neither unroutable nor private (the chart refuses
    both at install, where the address is given)."""
    if os.environ.get("EDGE_HOPS") != "1" and os.environ.get("TRUST_LIST_HOP") != "1":
        return set()
    meta = d.get("metadata") or {}
    ann, spec, name = meta.get("annotations") or {}, d.get("spec") or {}, str(meta.get("name") or "")
    if not (d.get("kind") == "NetworkPolicy" and name.endswith("-trust-list") and isinstance(ann, dict)
            and "ztd.facis.io/connector-route" not in ann and "ztd.facis.io/connector-hop" not in ann
            and isinstance(spec, dict) and set(spec) == {"podSelector", "policyTypes", "egress"}
            and spec["policyTypes"] == ["Egress"]):
        return set()
    entry = {"matchLabels": {"app.kubernetes.io/name": name.removesuffix("-trust-list")}}
    if spec["podSelector"] != entry or entry not in entry_selectors:
        return set()
    eg = spec["egress"]
    if not (isinstance(eg, list) and len(eg) == 1 and isinstance(eg[0], dict) and set(eg[0]) == {"to", "ports"}
            and eg[0]["ports"] == [{"protocol": "TCP", "port": 443}]):
        return set()
    to = eg[0]["to"]
    if not (isinstance(to, list) and len(to) == 1 and isinstance(to[0], dict) and set(to[0]) == {"ipBlock"}
            and isinstance(to[0]["ipBlock"], dict) and set(to[0]["ipBlock"]) == {"cidr"}):
        return set()
    cidr = to[0]["ipBlock"]["cidr"]
    try:
        if not (isinstance(cidr, str) and cidr.endswith("/32") and ipaddress.IPv4Network(cidr)):
            return set()
    except ValueError:
        return set()
    if any(ipaddress.IPv4Network(cidr).subnet_of(ipaddress.IPv4Network(n)) for n in TRUST_LIST_NEVER):
        return set()
    return {"key ipBlock at spec.egress.0.to.0.ipBlock", f"address {cidr} at spec.egress.0.to.0.ipBlock.cidr"}
def edge_fields(d, channel=False):
    """The address findings a gateway edge hop may carry, and only those; empty unless this scan is
    of a gateway chart's own render (connector-gateway or atls-gateway, EDGE_HOPS=1) in a direct mode
    (channel false: no route policy of the file carries ztd.facis.io/connector-mode) and the policy
    has exactly the shape those charts render for that hop (ZT-25 covers the mesh; these two hops
    leave it)."""
    trust_list = trust_list_fields(d)
    if trust_list:
        return trust_list
    if os.environ.get("EDGE_HOPS") != "1" or channel:
        return set()
    ann = (d.get("metadata") or {}).get("annotations") or {}
    spec, hop = d.get("spec") or {}, hop_of(d)
    if not ann.get("ztd.facis.io/connector-route"):
        return set()
    def one_port(p):  # one TCP port, 1-65535: zero, null or empty opens every port
        return isinstance(p, (int, str)) and not isinstance(p, bool) and re.fullmatch(r"[1-9][0-9]{0,4}", str(p)) and int(p) <= 65535
    def tcp_ports(ports):
        return isinstance(ports, list) and ports and all(
            isinstance(p, dict) and set(p) == {"port", "protocol"} and p["protocol"] == "TCP" and one_port(p["port"]) for p in ports)
    if hop == "gateway-to-peer" and d.get("kind") == "CiliumNetworkPolicy" and set(spec) == {"endpointSelector", "egress"}:
        sel, eg = spec["endpointSelector"], spec["egress"]
        account = {"io.cilium.k8s.policy.serviceaccount": ((sel or {}).get("matchLabels") or {}).get("io.cilium.k8s.policy.serviceaccount")}
        # The attested egress's lane out (route attested-egress:<peer>) must name the egress role as well
        # as its account: selected by an account alone, it would hand a lane out of the cluster to any
        # pod of that account, the ingress role's included when an account were shared.
        role = {"matchLabels": {**account, "app.kubernetes.io/component": "egress"}}
        shapes = (role,) if str(ann["ztd.facis.io/connector-route"]).startswith("attested-egress:") else ({"matchLabels": account}, role)
        if not (sel in shapes
                and isinstance(eg, list) and len(eg) == 1 and set(eg[0]) == {"toCIDR", "toPorts"}):
            return set()
        cidr, tp = eg[0]["toCIDR"], eg[0]["toPorts"]
        if not (isinstance(cidr, list) and len(cidr) == 1 and str(cidr[0]).endswith("/32")
                and isinstance(tp, list) and len(tp) == 1 and set(tp[0]) == {"ports"} and tcp_ports(tp[0]["ports"])):
            return set()
        try:
            ipaddress.IPv4Network(cidr[0])
        except ValueError:
            return set()
        return {"key toCIDR at spec.egress.0.toCIDR", f"address {cidr[0]} at spec.egress.0.toCIDR.0"}
    if hop == "outside-to-entry" and d.get("kind") == "NetworkPolicy" and set(spec) == {"podSelector", "policyTypes", "ingress"}:
        ing = spec["ingress"]
        if not (spec["policyTypes"] == ["Ingress"] and isinstance(ing, list) and len(ing) == 1
                and set(ing[0]) == {"from", "ports"} and tcp_ports(ing[0]["ports"]) and ing[0]["from"]):
            return set()
        allowed = set()
        for i, src in enumerate(ing[0]["from"]):
            if not (isinstance(src, dict) and set(src) == {"ipBlock"} and set(src["ipBlock"] or {}) == {"cidr"}):
                return set()
            allowed |= {f"key ipBlock at spec.ingress.0.from.{i}.ipBlock", f"address {src['ipBlock']['cidr']} at spec.ingress.0.from.{i}.ipBlock.cidr"}
        return allowed
    return set()
ADMIN = "ztd.facis.io/admin-entry"
def admin_fields(d):
    """The address findings the scenario-hook runner's public entry may carry, and only those; empty
    unless this scan is of that chart's render (ADMIN_ENTRY=1) and the policy, annotated as the entry,
    has exactly the shape the chart renders: ORCE's egress range(s) to the one port 8443."""
    if os.environ.get("ADMIN_ENTRY") != "1":
        return set()
    if ((d.get("metadata") or {}).get("annotations") or {}).get(ADMIN) != "scenario-hooks":
        return set()
    def narrow(c):
        try:
            n = ipaddress.IPv4Network(c)
        except (ValueError, TypeError):
            return False
        return n.prefixlen >= 16
    spec, kind = d.get("spec") or {}, d.get("kind")
    if kind == "NetworkPolicy":
        ing = spec.get("ingress")
        if not (isinstance(ing, list) and len(ing) == 1 and isinstance(ing[0], dict) and set(ing[0]) == {"from", "ports"}
                and ing[0]["ports"] == [{"port": 8443, "protocol": "TCP"}] and ing[0]["from"]):
            return set()
        allowed = set()
        for i, src in enumerate(ing[0]["from"]):
            if not (isinstance(src, dict) and set(src) == {"ipBlock"} and set(src["ipBlock"] or {}) == {"cidr"}
                    and narrow(src["ipBlock"]["cidr"])):
                return set()
            allowed |= {f"key ipBlock at spec.ingress.0.from.{i}.ipBlock", f"address {src['ipBlock']['cidr']} at spec.ingress.0.from.{i}.ipBlock.cidr"}
        return allowed
    if kind == "AuthorizationPolicy":
        rules = spec.get("rules")
        if not (spec.get("action") == "ALLOW" and isinstance(rules, list) and len(rules) == 1 and isinstance(rules[0], dict)
                and set(rules[0]) == {"from", "to"} and rules[0]["to"] == [{"operation": {"ports": ["8443"]}}]):
            return set()
        frm = rules[0]["from"]
        if not (isinstance(frm, list) and len(frm) == 1 and isinstance(frm[0], dict) and set(frm[0]) == {"source"}
                and set(frm[0]["source"] or {}) == {"ipBlocks"}):
            return set()
        blocks = frm[0]["source"]["ipBlocks"]
        if not (isinstance(blocks, list) and blocks and all(narrow(b) for b in blocks)):
            return set()
        return {"key ipBlocks at spec.rules.0.from.0.source.ipBlocks"} | {
            f"address {b} at spec.rules.0.from.0.source.ipBlocks.{i}" for i, b in enumerate(blocks)}
    return set()
policies, bad = 0, 0
for f in files:
    release = f.rsplit("/", 1)[-1].removesuffix(".yaml")
    try:
        docs = list(yaml.safe_load_all(open(f)))
    except (OSError, yaml.YAMLError) as e:
        print(f"FAIL {label}: {release}: the rendering cannot be read: {e}")
        bad += 1
        continue
    channel = any(isinstance(d, dict) and ((d.get("metadata") or {}).get("annotations") or {}).get("ztd.facis.io/connector-mode")
                  for d in docs)
    entry_selectors[:] = [(d.get("spec") or {}).get("podSelector") for d in docs
                          if isinstance(d, dict) and d.get("kind") == "NetworkPolicy" and hop_of(d) == "entry-to-upstream"]
    for d in docs:
        if not isinstance(d, dict) or d.get("kind") not in KINDS:
            continue
        policies += 1
        meta = d.get("metadata") or {}
        name = f"{d['kind']} {meta.get('namespace', '<cluster>')}/{meta.get('name')}"
        found = []
        walk(d, "", found)
        excused = edge_fields(d, channel) | admin_fields(d)
        found = [w for w in found if w not in excused]
        if not found and edge_fields(d, channel):
            print(f"EDGE {label}: {release} {name}: declared Connector edge hop {hop_of(d)}")
            continue
        if not found and admin_fields(d):
            print(f"ADMIN {label}: {release} {name}: declared administrative entry scenario-hooks")
            continue
        for what in found:
            print(f"FAIL {label}: {release} {name}: {what}")
            bad += 1
print(f"{policies} policies")
sys.exit(1 if bad else 0)
PY
}

edge_hops= admin_entry=
if [ "${1:-}" = --edge-manifest ]; then shift; set -- --manifest "$@"; edge_hops=1; fi
if [ "${1:-}" = --admin-manifest ]; then shift; set -- --manifest "$@"; admin_entry=1; fi
if [ "${1:-}" = --manifest ]; then
  [ $# -ge 3 ] || { echo "usage: $0 --manifest <label> <rendered-file>..." >&2; exit 2; }
  label=$2; shift 2
  out=$(EDGE_HOPS=$edge_hops ADMIN_ENTRY=$admin_entry scan "$label" "$@"); rc=$?
  grep -E '^(FAIL|EDGE|ADMIN)' <<<"$out"
  [ $rc -eq 0 ] && echo "$label: $(tail -1 <<<"$out"), no undeclared address"
  exit $rc
fi
case ${1:-} in -*) echo "unknown option: $1" >&2; exit 2;; esac

zones=("$@")
[ ${#zones[@]} -gt 0 ] || mapfile -t zones < <(default_zones "$umbrella")
# The composition's zones, in the default run only (zone files given name zones only).
compositions=()
[ $# -gt 0 ] || mapfile -t compositions < <(composition_zones "$umbrella")

failures=0
for zone in "${zones[@]}" ${compositions[@]+"${compositions[@]}"}; do
  label=${zone#"$root"/}
  [ -f "$zone" ] || { echo "FAIL $label: no such zone file"; failures=$((failures + 1)); continue; }
  render=render_zone
  case $zone in "$umbrella"/ci/composition/*) render=render_composition ;; esac
  if ! $render "$root" "$zone" "$work/$(printf '%s' "$label" | tr '/' '_')"; then
    echo "FAIL $label: $render_error"
    failures=$((failures + 1)); continue
  fi
  # The attested-channel gateway release, when the zone installs it, is the one zone render whose two
  # edge hops may name an address (as the chart's own scan below declares them); a connector-gateway
  # release of the composition may declare its entry's trust-list lane (entry-to-trust-list) and nothing
  # else; every other release is scanned with no excuse.
  entry_releases=" "
  if [ "$render" = render_composition ]; then
    while read -r chart release _; do
      [ "$chart" = connector-gateway ] && entry_releases+="$release "
    done < <(composition_releases "$zone")
  fi
  mesh_files=() gateway_files=() entry_files=()
  for f in "${render_files[@]}"; do
    case $f in
      */ztd-atls-gateway.yaml) gateway_files+=("$f") ;;
      *) case $entry_releases in *" $(basename "$f" .yaml) "*) entry_files+=("$f") ;; *) mesh_files+=("$f") ;; esac ;;
    esac
  done
  out=$(EDGE_HOPS= scan "$label" "${mesh_files[@]}"); rc=$?
  grep -E '^(FAIL|EDGE)' <<<"$out"
  summary=$(tail -1 <<<"$out")
  if [ ${#entry_files[@]} -gt 0 ]; then
    entry=$(EDGE_HOPS="" TRUST_LIST_HOP=1 scan "$label" "${entry_files[@]}") || rc=1
    grep -E '^(FAIL|EDGE)' <<<"$entry"
    summary="$summary, $(tail -1 <<<"$entry") of the Connector's gateways"
  fi
  if [ ${#gateway_files[@]} -gt 0 ]; then
    gw=$(EDGE_HOPS=1 scan "$label" "${gateway_files[@]}") || rc=1
    grep -E '^(FAIL|EDGE)' <<<"$gw"
    summary="$summary, $(tail -1 <<<"$gw") of ztd-atls-gateway"
  fi
  if [ $rc -eq 0 ]; then
    echo "$label (mesh.mode $render_mode): $summary rendered by $render_releases, no undeclared address"
  else
    failures=$((failures + 1))
  fi
done
# The component charts (only in the default run: zone files given name zones only).
if [ $# -eq 0 ]; then
  for chart in "$root"/deployment/helm/*/; do
    chart=${chart%/}; name=$(basename "$chart")
    case $name in ztd|zone-policy|ztd-openbao) continue;; esac
    [ -f "$chart/ci/values.yaml" ] || continue
    for variant in "" "$chart"/ci/*-values.yaml; do
      [ -z "$variant" ] || [ -f "$variant" ] || continue
      label=${chart#"$root"/}${variant:+ (ci/$(basename "$variant"))}
      file=$work/chart-$name-$(basename "${variant:-values.yaml}")
      # A variant installed into a fixed namespace names it in ci/<variant>-namespace, as check-charts.sh reads it.
      ns=""
      [ -z "$variant" ] || [ ! -f "${variant%-values.yaml}-namespace" ] || ns=$(head -1 "${variant%-values.yaml}-namespace")
      if ! helm template "$name" "$chart" ${ns:+--namespace "$ns"} -f "$chart/ci/values.yaml" ${variant:+-f "$variant"} >"$file" 2>"$file.err"; then
        echo "FAIL $label: render failed: $(head -1 "$file.err")"
        failures=$((failures + 1)); continue
      fi
      edge= admin=
      case $name in connector-gateway | atls-gateway) edge=1 ;; scenario-hooks) admin=1 ;; esac
      out=$(EDGE_HOPS=$edge ADMIN_ENTRY=$admin scan "$label" "$file"); rc=$?
      grep -E '^(FAIL|EDGE|ADMIN)' <<<"$out"
      if [ $rc -eq 0 ]; then echo "$label: $(tail -1 <<<"$out"), no undeclared address"; else failures=$((failures + 1)); fi
    done
  done
fi
if [ "$failures" -gt 0 ]; then
  echo "$failures zone file(s) or chart rendering(s) render a policy that names an address" >&2
  exit 1
fi
echo "no policy of any zone or component chart names an undeclared address"
