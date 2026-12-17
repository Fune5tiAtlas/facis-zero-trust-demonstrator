#!/usr/bin/env python3
"""ZT-01 mesh-coverage inventory of one cluster, from the JSON that collect.sh read.

Usage: inventory.py <cluster name> <collect.sh out dir>  -> TSV on stdout, summary on stderr.
Exit status: 0 when every workload is covered or excluded, 1 on a gap or an undecided scope,
2 when an input could not be read (incomplete, never a pass).
Reads files only; never talks to a cluster.
"""
import json
import os
import sys

# Namespaces whose workloads are infrastructure, not demonstrator services, with the repository
# text that declares them outside the mesh. Everything not listed here is a demonstrator workload.
# ponytail: a namespace table, not per-workload rules; split it when a namespace mixes both.
EXCLUDED = {
    "kube-system": ("provider", "docs/architecture.md:889 (bypass list, node level: provider agents)"),
    "kube-public": ("provider", "docs/architecture.md:889"),
    "kube-node-lease": ("provider", "docs/architecture.md:889"),
    "istio-system": ("mesh-control-plane", "docs/architecture.md:173-176,408 (Istio control plane not meshed; L3/L4 openings)"),
    "spire-system": ("identity-control-plane", "docs/architecture.md:173-176,408 (SPIRE control plane not meshed)"),
    "argocd": ("cluster-administration", "docs/architecture.md:887 (bypass list, cluster administration)"),
    "gatekeeper-system": ("admission-control-plane", "docs/architecture.md:886 (API server -> control-plane webhooks, controlPlaneWebhooks)"),
    "ztd-network-check": ("diagnostic", "docs/architecture.md:891 (source-ip-check, unmeshed, nothing uses it)"),
    "ztd-wallet": ("public-edge-no-inner-calls", "docs/architecture.md:882 (outside planes, mesh and SPIRE; reaches no address; approved 4 Dec 2026)"),
}


# A demonstrator component outside the mesh whose scope no repository text settles.
UNDECIDED = {
    ("gatekeeper-system", "ztd-admission-provider"): "project-built Gatekeeper external data provider; Gatekeeper calls it outside the mesh; docs/architecture.md:886 covers API server -> webhook only",
    ("cert-manager", "*"): "cluster add-on; no repository text declares it outside the mesh",
}
REQUIRED = ("namespaces", "pods", "services", "deployments", "statefulsets", "daemonsets", "jobs", "cronjobs",
            "replicasets", "peerauthentications", "authorizationpolicies", "clusterspiffeids", "istio-configmaps",
            "networkpolicies")
# Ports where mesh mTLS is off by design: the entry takes TLS from outside the cluster there.
# (namespace, pod app.kubernetes.io/name, pod app.kubernetes.io/component, port) ->
# (the line that documents it, an AuthorizationPolicy whose presence ends the exemption or None).
# Any other non-STRICT port is a gap. The entry's exemption holds in direct mode only: behind the
# channel its chart renders `<name>-channel` and keeps the port STRICT.
PORT_EXEMPT = {
    ("ztd-data", "atls-gateway", "ingress", "8443"): ("docs/architecture.md:860 (outside -> entry; mutual TLS off on the entry's port)", None),
    ("ztd-m3-b", "atls-gateway", "ingress", "8443"): ("docs/architecture.md:860", None),
    ("ztd-m3-b", "ztd-edge", "connector-gateway", "8443"): ("docs/architecture.md:860; deployment/helm/connector-gateway/templates/policies.yaml:285 (direct mode)", "ztd-edge-channel"),
}
SPIRE_CLASS = "spire-system-spire"  # deployment/helm/zone-policy/values.yaml:21
# The SPIFFE ID shape the zones' registration rule must have for the derived identity to hold.
SPIFFE_TEMPLATE = "spiffe://{{ .TrustDomain }}/ns/{{ .PodMeta.Namespace }}/sa/{{ .PodSpec.ServiceAccountName }}"


def load(d, name):
    with open(os.path.join(d, name + ".json")) as f:
        return json.load(f)


def matches(selector, labels):
    sel = (selector or {}).get("matchLabels") or {}
    if not all(labels.get(k) == v for k, v in sel.items()):
        return False
    for e in (selector or {}).get("matchExpressions") or []:
        k, op, vals = e["key"], e["operator"], e.get("values") or []
        ok = {"Exists": k in labels, "DoesNotExist": k not in labels,
              "In": labels.get(k) in vals, "NotIn": labels.get(k) not in vals}[op]
        if not ok:
            return False
    return True


def has_sidecar(pod):
    # An injected sidecar carries the injector's status annotation; ztunnel's container is also
    # named istio-proxy, so the container name alone is not enough.
    names = [c["name"] for c in pod["spec"].get("containers", []) + pod["spec"].get("initContainers", [])]
    return "istio-proxy" in names and "sidecar.istio.io/status" in pod["metadata"].get("annotations", {})


def main():
    cluster, d = sys.argv[1], sys.argv[2]
    files, unreadable = {}, []
    for k in REQUIRED:  # a missing, malformed or failed read is incomplete, never "nothing there"
        try:
            files[k] = load(d, k)
            if not isinstance(files[k], dict) or files[k].get("_unreadable") or not isinstance(files[k].get("items"), list):
                unreadable.append(k)
        except (OSError, ValueError):
            unreadable.append(k)
    if unreadable:  # a failed read never counts as "nothing there"
        print(f"{cluster}: INCOMPLETE, unreadable: {', '.join(unreadable)}", file=sys.stderr)
        return 2
    ns_labels = {n["metadata"]["name"]: n["metadata"].get("labels", {}) for n in files["namespaces"]["items"]}
    pods = [p for p in files["pods"]["items"] if p["status"].get("phase") == "Running"]
    services = files["services"]["items"]
    pas = files["peerauthentications"]["items"]
    azs = files["authorizationpolicies"]["items"]
    mesh = next(c for c in files["istio-configmaps"]["items"] if c["metadata"]["name"] == "istio")["data"]["mesh"]
    td = next(l.split(":", 1)[1].strip() for l in mesh.splitlines() if l.strip().startswith("trustDomain:"))
    td = td.strip("'\"")  # a quoted YAML scalar
    if not td or any(c in td for c in " /'\""):
        print(f"{cluster}: INCOMPLETE, unusable trustDomain {td!r}", file=sys.stderr)
        return 2
    root = next((l.split(":", 1)[1].strip() for l in mesh.splitlines() if l.strip().startswith("rootNamespace:")), "istio-system")
    spiffeids = files["clusterspiffeids"]
    # No ClusterSPIFFEID API means no SPIRE controller. On a cluster that runs SPIRE anyway, that is
    # no identity, not a fallback to istiod's CA.
    spire = not spiffeids.get("_absent")
    spire_running = any(p["metadata"]["namespace"] == "spire-system" for p in pods)

    # Every running pod is assigned to its top owner (ReplicaSet -> Deployment, Job -> CronJob);
    # a pod whose owner is not one of the rows below gets a row of its own, so none goes uncounted.
    owners = {}
    for k in ("replicasets", "jobs"):
        for o in files[k]["items"]:
            ref = (o["metadata"].get("ownerReferences") or [{}])[0]
            owners[(k, o["metadata"]["namespace"], o["metadata"]["name"])] = (ref.get("kind"), ref.get("name"))
    kinds = {"ReplicaSet": "replicasets", "Job": "jobs"}

    def top(pod):
        ref = (pod["metadata"].get("ownerReferences") or [{}])[0]
        kind, name, ns = ref.get("kind"), ref.get("name"), pod["metadata"]["namespace"]
        while kind in kinds and (kinds[kind], ns, name) in owners and owners[(kinds[kind], ns, name)][0]:
            kind, name = owners[(kinds[kind], ns, name)]
        return kind, ns, name

    rows = {}
    for kind in ("Deployment", "StatefulSet", "DaemonSet", "CronJob"):
        for w in files[kind.lower() + "s"]["items"]:
            t = w["spec"]["jobTemplate"]["spec"]["template"] if kind == "CronJob" else w["spec"]["template"]
            rows[(kind, w["metadata"]["namespace"], w["metadata"]["name"])] = (t, [])
    for p in pods:
        key = top(p)
        if key not in rows:
            key = ("Pod", p["metadata"]["namespace"], p["metadata"]["name"])
            rows[key] = (p, [])
        rows[key][1].append(p)

    cols = ["cluster", "namespace", "kind", "name", "running_pods", "service_account", "ns_plane",
            "ns_enrolment", "enrolment", "spiffe_id", "identity_issuer", "peerauthentication", "effective_mtls",
            "port_level_mtls", "authorization_policies", "services", "class", "status", "basis"]
    print("\t".join(cols))
    counts = {}
    for (kind, ns, name), (tmpl, wpods) in sorted(rows.items(), key=lambda x: (x[0][1], x[0][2], x[0][0])):
        nl = ns_labels.get(ns, {})
        tlabels = tmpl["metadata"].get("labels", {})
        tann = tmpl["metadata"].get("annotations", {})
        sa = tmpl["spec"].get("serviceAccountName") or "default"
        inj = nl.get("istio-injection") == "enabled" or "istio.io/rev" in nl
        amb = nl.get("istio.io/dataplane-mode") == "ambient"
        ns_enrol = "sidecar-injection" if inj else ("ambient" if amb else "none")
        opt_out = tann.get("sidecar.istio.io/inject") == "false" or tlabels.get("sidecar.istio.io/inject") == "false" \
            or tlabels.get("istio.io/dataplane-mode") == "none"
        if wpods:
            side = [has_sidecar(p) for p in wpods]
            # ambient capture is per pod: istio-cni marks each captured pod with this annotation
            capt = [(p["metadata"].get("annotations") or {}).get("ambient.istio.io/redirection") == "enabled" for p in wpods]
            enrol = ("sidecar" if all(side) else "ambient" if all(capt) else
                     "partial" if any(side) or any(capt) else "none")
        else:
            enrol = ("sidecar (template only)" if inj and not opt_out else
                     "ambient (template only)" if amb and not opt_out else "none (template only)")
        enrolled = enrol.split(" ")[0] in ("sidecar", "ambient")
        def oldest(lst):
            return sorted(lst, key=lambda p: p["metadata"].get("creationTimestamp", ""))[:1]

        def evaluate(labels, sa):
            """Identity, PeerAuthentication and non-STRICT ports for one pod's labels and account."""
            if not spire:
                issuer = ("NONE: SPIRE runs but its ClusterSPIFFEID API is absent" if spire_running
                          else "istiod CA (no SPIRE on this cluster)")
            else:
                ids = [c["metadata"]["name"] for c in spiffeids["items"]
                       if matches(c["spec"].get("namespaceSelector"), nl) and matches(c["spec"].get("podSelector"), labels)
                       and c["spec"].get("spiffeIDTemplate") == SPIFFE_TEMPLATE and c["spec"].get("className") == SPIRE_CLASS]
                issuer = "SPIRE eligible via ClusterSPIFFEID " + ",".join(ids) if ids else "NONE: no ClusterSPIFFEID with the expected template selects it"
            # workload selector in ns > namespace-wide in ns > mesh root; UNSET inherits; oldest wins at a level
            sel_pa = oldest([p for p in pas if p["metadata"]["namespace"] == ns and p["spec"].get("selector")
                             and matches(p["spec"]["selector"], labels)])
            nsw_pa = oldest([p for p in pas if p["metadata"]["namespace"] == ns and not p["spec"].get("selector")])
            root_pa = oldest([p for p in pas if p["metadata"]["namespace"] == root and not p["spec"].get("selector")])
            chain = sel_pa + nsw_pa + root_pa
            mode = next((m for m in ((p["spec"].get("mtls") or {}).get("mode", "UNSET") for p in chain) if m != "UNSET"),
                        "PERMISSIVE (Istio default)")
            ports = tuple(sorted(f"{port}:{v.get('mode')}" for p in sel_pa for port, v in (p["spec"].get("portLevelMtls") or {}).items()
                           if v.get("mode") not in ("STRICT", "UNSET", None)))  # UNSET inherits the workload mode
            names = ",".join(f'{p["metadata"]["namespace"]}/{p["metadata"]["name"]}' for p in chain) or "-"
            unexempt, basis = [], []
            for x in ports:
                key = (ns, labels.get("app.kubernetes.io/name", ""), labels.get("app.kubernetes.io/component", ""), x.split(":")[0])
                doc, ender = PORT_EXEMPT.get(key, (None, None))
                if doc and not (ender and any(a["metadata"]["namespace"] == ns and a["metadata"]["name"] == ender for a in azs)):
                    basis.append(doc)
                else:
                    unexempt.append(x)
            return issuer, names, mode, ports, sa, tuple(unexempt), "; ".join(basis)

        # Policy and identity are judged on every running pod's own labels and account (a rollout can
        # leave replicas that the current template no longer describes); template-only rows on the template.
        subjects = [(p["metadata"].get("labels", {}), p["spec"].get("serviceAccountName") or "default") for p in wpods] \
            or [(tlabels, sa)]
        results = [evaluate(l, a) for l, a in subjects]

        def agg(i, sep=" | "):  # one value when every replica agrees, else each observed value
            vals = sorted({r[i] for r in results})
            return vals[0] if len(vals) == 1 else sep.join(vals)
        issuer, pa_name, sa, exempt_basis = agg(0), agg(1), agg(4, ","), agg(6, "; ")
        modes = sorted({r[2] for r in results})
        mode = modes[0] if len(modes) == 1 else "MIXED: " + " | ".join(modes)
        ports = sorted({x for r in results for x in r[3]})
        unexempt = sorted({x for r in results for x in r[5]})
        spiffe = ",".join(f"spiffe://{td}/ns/{ns}/sa/{a}" for a in sa.split(",")) if enrolled else "-"
        ports = ";".join(ports) or "-"
        if not enrolled:
            issuer = "-"
            mode = f"n/a (not enrolled; policy {mode} not enforced)"

        # Recorded, not evaluated: which policies attach (root-namespace ones mesh-wide). Policies bound
        # by targetRefs attach to a waypoint or gateway, not to the pod, and are left out.
        az = [a for a in azs if a["metadata"]["namespace"] in (root, ns)
              and not (a["spec"].get("targetRefs") or a["spec"].get("targetRef"))
              and (not a["spec"].get("selector") or matches(a["spec"]["selector"], tlabels))]
        az_s = ",".join(f'{a["metadata"]["namespace"]}/{a["metadata"]["name"]}:{a["spec"].get("action", "ALLOW")}' for a in az) or "-"
        svcs = ",".join(s["metadata"]["name"] for s in services if s["metadata"]["namespace"] == ns
                        and s["spec"].get("selector") and all(tlabels.get(k) == v for k, v in s["spec"]["selector"].items())) or "-"

        if (ns, name) in UNDECIDED or (ns, "*") in UNDECIDED:
            cls, basis = "scope-undecided", UNDECIDED.get((ns, name)) or UNDECIDED[(ns, "*")]
            status = "undecided"
        elif ns in EXCLUDED:
            cls, basis = EXCLUDED[ns]
            status = "excluded"
        else:
            cls = "demonstrator"
            if enrolled and mode == "STRICT" and "NONE" not in issuer and not unexempt:
                status = ("covered" if ports == "-" else "covered-with-port-exception") + ("" if wpods else "-template-only")
                basis = f"enrolled; STRICT effective; identity: {issuer}" + ("" if ports == "-" else f"; port-level mTLS {ports}, documented: {exempt_basis}")
            else:
                status = "gap"
                basis = (f"enrolled, but {issuer}" if enrolled and "NONE" in issuer else
                         f"enrolled, but mTLS off on an undocumented port: {';'.join(unexempt)}" if enrolled and unexempt and mode == "STRICT" else
                         f"enrolled, but effective mTLS mode {mode}" if enrolled else
                         "only some replicas enrolled" if enrol == "partial" else
                         "not enrolled in the mesh" + (" (explicit opt-out in pod template)" if opt_out else ""))
        counts[status] = counts.get(status, 0) + 1
        print("\t".join(map(str, [cluster, ns, kind, name, len(wpods), sa, nl.get("ztd.facis.io/plane", "-"),
                                  ns_enrol, enrol, spiffe, issuer, pa_name, mode, ports, az_s, svcs, cls, status, basis])))
    print(f"{cluster}: trust domain {td}; " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())), file=sys.stderr)
    return 1 if counts.get("gap") or counts.get("undecided") else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (KeyError, IndexError, StopIteration, TypeError, AttributeError) as e:  # unusable input content
        print(f"INCOMPLETE: input content not usable ({type(e).__name__}: {e})", file=sys.stderr)
        sys.exit(2)
