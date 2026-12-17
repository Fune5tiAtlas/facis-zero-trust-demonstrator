#!/usr/bin/env python3
"""ZT-01 mesh-coverage inventory of one cluster, from the JSON that collect.sh read.

Usage: inventory.py <cluster name> <collect.sh out dir>  -> TSV on stdout, summary on stderr.
Exit status: 0 when every workload is covered or excluded, 1 when at least one is a gap.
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
    "cert-manager": ("certificate-infrastructure", "no repository text declares it; cluster add-on, makes no call to a demonstrator service"),
    "ztd-network-check": ("diagnostic", "docs/architecture.md:891 (source-ip-check, unmeshed, nothing uses it)"),
    "ztd-wallet": ("public-edge-no-inner-calls", "docs/architecture.md:882 (outside planes, mesh and SPIRE; reaches no address; approved 4 Dec 2026)"),
}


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
    ns_labels = {n["metadata"]["name"]: n["metadata"].get("labels", {}) for n in load(d, "namespaces")["items"]}
    pods = [p for p in load(d, "pods")["items"] if p["status"].get("phase") == "Running"]
    services = load(d, "services")["items"]
    pas = load(d, "peerauthentications")["items"]
    azs = load(d, "authorizationpolicies")["items"]
    mesh = next(c for c in load(d, "istio-configmaps")["items"] if c["metadata"]["name"] == "istio")["data"]["mesh"]
    td = next(l.split(":", 1)[1].strip() for l in mesh.splitlines() if l.strip().startswith("trustDomain:"))
    root = next((l.split(":", 1)[1].strip() for l in mesh.splitlines() if l.strip().startswith("rootNamespace:")), "istio-system")
    try:
        spiffeids = load(d, "clusterspiffeids")
    except FileNotFoundError:
        spiffeids = {"_unreadable": True}
    spire = not spiffeids.get("_unreadable")
    ztunnel = any(p["metadata"]["name"].startswith("ztunnel-") and p["metadata"]["namespace"] == "istio-system" for p in pods)

    workloads = []
    for kind in ("deployments", "statefulsets", "daemonsets"):
        for w in load(d, kind)["items"]:
            workloads.append((kind[:-1], w, w["spec"]["selector"], w["spec"]["template"]))
    for cj in load(d, "cronjobs")["items"]:
        t = cj["spec"]["jobTemplate"]["spec"]["template"]
        workloads.append(("cronjob", cj, None, t))
    for p in pods:  # bare pods with no controller
        if not p["metadata"].get("ownerReferences"):
            workloads.append(("pod", p, {"matchLabels": p["metadata"].get("labels", {})}, p))

    cols = ["cluster", "namespace", "kind", "name", "running_pods", "service_account", "ns_plane",
            "ns_enrolment", "enrolment", "spiffe_id", "identity_issuer", "peerauthentication", "effective_mtls",
            "port_exceptions", "authorization_policies", "services", "class", "status", "basis"]
    print("\t".join(cols))
    counts = {}
    for kind, w, selector, tmpl in sorted(workloads, key=lambda x: (x[1]["metadata"]["namespace"], x[1]["metadata"]["name"])):
        ns, name = w["metadata"]["namespace"], w["metadata"]["name"]
        nl = ns_labels.get(ns, {})
        tlabels = tmpl["metadata"].get("labels", {})
        tann = tmpl["metadata"].get("annotations", {})
        if kind == "cronjob":
            wpods = []
        else:
            wpods = [p for p in pods if p["metadata"]["namespace"] == ns and matches(selector, p["metadata"].get("labels", {}))]
        sa = tmpl["spec"].get("serviceAccountName") or "default"
        inj = nl.get("istio-injection") == "enabled" or "istio.io/rev" in nl
        amb = nl.get("istio.io/dataplane-mode") == "ambient"
        ns_enrol = "sidecar-injection" if inj else ("ambient" if amb else "none")
        opt_out = tann.get("sidecar.istio.io/inject") == "false" or tlabels.get("sidecar.istio.io/inject") == "false" \
            or tlabels.get("istio.io/dataplane-mode") == "none"
        if wpods:
            side = [has_sidecar(p) for p in wpods]
            if all(side):
                enrol = "sidecar"
            elif any(side):
                enrol = "sidecar-partial"
            elif amb and ztunnel and not opt_out:
                enrol = "ambient"
            else:
                enrol = "none"
        else:
            enrol = ("sidecar (template, no running pod)" if inj and not opt_out else
                     "ambient (template, no running pod)" if amb and not opt_out else "none (no running pod)")
        enrolled = enrol.startswith("sidecar") or enrol.startswith("ambient")
        spiffe = f"spiffe://{td}/ns/{ns}/sa/{sa}" if enrolled else "-"
        # On a SPIRE cluster the identity exists only if a ClusterSPIFFEID selects the namespace and pod.
        if not enrolled:
            issuer = "-"
        elif not spire:
            issuer = "istiod CA (no SPIRE on this cluster)"
        else:
            ids = [c["metadata"]["name"] for c in spiffeids["items"]
                   if matches(c["spec"].get("namespaceSelector"), nl) and matches(c["spec"].get("podSelector"), tlabels)]
            issuer = "SPIRE via ClusterSPIFFEID " + ",".join(ids) if ids else "NONE: no ClusterSPIFFEID selects it"

        # PeerAuthentication precedence: workload selector in ns > namespace-wide in ns > mesh root.
        ns_pas = [p for p in pas if p["metadata"]["namespace"] == ns]
        sel_pa = [p for p in ns_pas if p["spec"].get("selector") and matches(p["spec"]["selector"], tlabels)]
        nsw_pa = [p for p in ns_pas if not p["spec"].get("selector")]
        root_pa = [p for p in pas if p["metadata"]["namespace"] == root and not p["spec"].get("selector")]
        eff = sel_pa or nsw_pa or root_pa
        pa_name = ",".join(f'{p["metadata"]["namespace"]}/{p["metadata"]["name"]}' for p in eff) or "-"
        mode = ",".join(sorted({(p["spec"].get("mtls") or {}).get("mode", "UNSET") for p in eff})) or "none"
        ports = ";".join(f'{port}:{v.get("mode")}' for p in eff for port, v in (p["spec"].get("portLevelMtls") or {}).items()) or "-"
        if not enrolled:
            mode = f"n/a (not enrolled; policy {mode} not enforced)"

        az = [a for a in azs if (a["metadata"]["namespace"] == root and not a["spec"].get("selector"))
              or (a["metadata"]["namespace"] == ns and (not a["spec"].get("selector") or matches(a["spec"]["selector"], tlabels)))]
        az_s = ",".join(f'{a["metadata"]["namespace"]}/{a["metadata"]["name"]}:{a["spec"].get("action", "ALLOW")}' for a in az) or "-"
        svcs = ",".join(s["metadata"]["name"] for s in services if s["metadata"]["namespace"] == ns
                        and s["spec"].get("selector") and all(tlabels.get(k) == v for k, v in s["spec"]["selector"].items())) or "-"

        if ns in EXCLUDED:
            cls, basis = EXCLUDED[ns]
            status = "excluded"
        else:
            cls = "demonstrator"
            if enrolled and mode == "STRICT" and not issuer.startswith("NONE"):
                status = "covered" if ports == "-" else "covered-with-port-exception"
                basis = f"enrolled; STRICT effective; identity: {issuer}" + ("" if ports == "-" else f"; mTLS DISABLE on {ports} (entry port for traffic from outside the cluster)")
            else:
                status = "gap"
                basis = (f"enrolled, but {issuer}" if enrolled and issuer.startswith("NONE") else
                         f"enrolled, but effective mTLS mode {mode}" if enrolled else
                         "not enrolled in the mesh" + (" (explicit opt-out in pod template)" if opt_out else ""))
        counts[status] = counts.get(status, 0) + 1
        print("\t".join(map(str, [cluster, ns, kind, name, len(wpods), sa, nl.get("ztd.facis.io/plane", "-"),
                                  ns_enrol, enrol, spiffe, issuer, pa_name, mode, ports, az_s, svcs, cls, status, basis])))
    print(f"{cluster}: trust domain {td}; " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())), file=sys.stderr)
    return 1 if counts.get("gap") else 0


if __name__ == "__main__":
    sys.exit(main())
