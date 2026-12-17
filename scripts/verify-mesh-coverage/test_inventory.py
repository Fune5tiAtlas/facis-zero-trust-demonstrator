#!/usr/bin/env python3
"""Self-check of inventory.py on a synthetic cluster: python3 -I test_inventory.py"""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))


def dep(ns, name, labels, ann=None):
    return {"metadata": {"namespace": ns, "name": name},
            "spec": {"selector": {"matchLabels": labels},
                     "template": {"metadata": {"labels": labels, "annotations": ann or {}},
                                  "spec": {"serviceAccountName": name}}}}


def pod(ns, name, labels, sidecar, suffix="x", owner="Deployment"):
    ann = {"sidecar.istio.io/status": "{}"} if sidecar else {}
    containers = [{"name": "app"}] + ([{"name": "istio-proxy"}] if sidecar else [])
    return {"metadata": {"namespace": ns, "name": name + "-" + suffix, "labels": labels, "annotations": ann,
                         "ownerReferences": [{"kind": owner, "name": name}]},
            "spec": {"containers": containers, "serviceAccountName": name}, "status": {"phase": "Running"}}


def pa(ns, name, mode, selector=None, ports=None):
    spec = {"mtls": {"mode": mode}}
    if selector:
        spec["selector"] = {"matchLabels": selector}
    if ports:
        spec["portLevelMtls"] = ports
    return {"metadata": {"namespace": ns, "name": name}, "spec": spec}


def run(files):
    with tempfile.TemporaryDirectory() as d:
        base = {k: {"items": []} for k in ("namespaces", "pods", "services", "deployments", "statefulsets",
                                            "daemonsets", "cronjobs", "peerauthentications", "authorizationpolicies",
                                            "replicasets", "jobs")}
        base["clusterspiffeids"] = {"items": [], "_absent": True}
        base["networkpolicies"] = {"items": []}
        base["istio-configmaps"] = {"items": [{"metadata": {"name": "istio"},
                                               "data": {"mesh": "rootNamespace: istio-system\ntrustDomain: t.example\n"}}]}
        base.update(files)
        for k, v in base.items():
            with open(os.path.join(d, k + ".json"), "w") as f:
                json.dump(v, f)
        p = subprocess.run([sys.executable, "-I", os.path.join(HERE, "inventory.py"), "c", d],
                           capture_output=True, text=True)
        rows = [dict(zip(p.stdout.splitlines()[0].split("\t"), l.split("\t"))) for l in p.stdout.splitlines()[1:]]
        return p.returncode, {r["name"]: r for r in rows}


ns = {"items": [{"metadata": {"name": "d", "labels": {"istio-injection": "enabled"}}},
                {"metadata": {"name": "istio-system", "labels": {}}}]}
L = lambda n: {"app": n}
code, rows = run({
    "namespaces": ns,
    "deployments": {"items": [dep("d", "a", L("a")), dep("d", "b", L("b")),
                              dep("d", "c", L("c"), {"sidecar.istio.io/inject": "false"}),
                              dep("istio-system", "istiod", L("istiod"))]},
    "pods": {"items": [pod("d", "a", L("a"), True), pod("d", "b", L("b"), True), pod("d", "c", L("c"), False),
                       pod("istio-system", "istiod", L("istiod"), False)]},
    "peerauthentications": {"items": [pa("istio-system", "default", "STRICT"),
                                      pa("d", "b", "STRICT", L("b"), {"8443": {"mode": "DISABLE"}})]},
})
assert code == 1, code
assert rows["a"]["status"] == "covered" and rows["a"]["spiffe_id"] == "spiffe://t.example/ns/d/sa/a", rows["a"]
# DISABLE on a port no line documents is a gap, not an exception.
assert rows["b"]["status"] == "gap" and rows["b"]["port_level_mtls"] == "8443:DISABLE", rows["b"]
assert rows["c"]["status"] == "gap" and "opt-out" in rows["c"]["basis"], rows["c"]
assert rows["istiod"]["status"] == "excluded", rows["istiod"]

# Partial enrolment (one replica without a sidecar) is a gap, not covered.
code, rows = run({
    "namespaces": ns,
    "deployments": {"items": [dep("d", "a", L("a"))]},
    "pods": {"items": [pod("d", "a", L("a"), True, "1"), pod("d", "a", L("a"), False, "2")]},
    "peerauthentications": {"items": [pa("istio-system", "default", "STRICT")]},
})
assert code == 1 and rows["a"]["status"] == "gap" and rows["a"]["enrolment"] == "partial", rows

# UNSET inherits STRICT from the root; a running pod with an unknown owner gets its own row.
code, rows = run({
    "namespaces": ns,
    "deployments": {"items": [dep("d", "a", L("a"))]},
    "pods": {"items": [pod("d", "a", L("a"), True), pod("d", "orphan", L("o"), False, owner="Job")]},
    "peerauthentications": {"items": [pa("istio-system", "default", "STRICT"),
                                      {"metadata": {"namespace": "d", "name": "u"}, "spec": {"selector": {"matchLabels": L("a")}}}]},
})
assert rows["a"]["status"] == "covered", rows["a"]
assert rows["orphan-x"]["status"] == "gap" and rows["orphan-x"]["kind"] == "Pod", rows
assert code == 1

# An unreadable input is an incomplete result (exit 2), never a pass.
code, rows = run({"deployments": {"items": [], "_unreadable": True}})
assert code == 2, code

# A namespace-wide PERMISSIVE overrides the mesh root STRICT: the workload is a gap.
code, rows = run({
    "namespaces": ns,
    "deployments": {"items": [dep("d", "a", L("a"))]},
    "pods": {"items": [pod("d", "a", L("a"), True)]},
    "peerauthentications": {"items": [pa("istio-system", "default", "STRICT"), pa("d", "ns", "PERMISSIVE")]},
})
assert code == 1 and rows["a"]["status"] == "gap", rows

# Everything covered: exit 0.
code, rows = run({
    "namespaces": ns,
    "deployments": {"items": [dep("d", "a", L("a"))]},
    "pods": {"items": [pod("d", "a", L("a"), True)]},
    "peerauthentications": {"items": [pa("istio-system", "default", "STRICT")]},
})
assert code == 0 and rows["a"]["status"] == "covered", rows
# SPIRE cluster: a meshed pod that no ClusterSPIFFEID selects has no identity, so it is a gap.
csid = {"items": [{"metadata": {"name": "plane-workloads"},
                   "spec": {"namespaceSelector": {"matchExpressions": [{"key": "plane", "operator": "Exists"}]},
                            "podSelector": {"matchLabels": {"spire": "true"}},
                            "spiffeIDTemplate": "spiffe://{{ .TrustDomain }}/ns/{{ .PodMeta.Namespace }}/sa/{{ .PodSpec.ServiceAccountName }}",
                            "className": "spire-system-spire"}}]}
ns_plane = {"items": [{"metadata": {"name": "d", "labels": {"istio-injection": "enabled", "plane": "data"}}}]}
code, rows = run({
    "namespaces": ns_plane, "clusterspiffeids": csid,
    "deployments": {"items": [dep("d", "a", {"app": "a", "spire": "true"}), dep("d", "b", L("b"))]},
    "pods": {"items": [pod("d", "a", {"app": "a", "spire": "true"}, True), pod("d", "b", L("b"), True)]},
    "peerauthentications": {"items": [pa("istio-system", "default", "STRICT")]},
})
assert rows["a"]["status"] == "covered" and "plane-workloads" in rows["a"]["identity_issuer"], rows["a"]
assert rows["b"]["status"] == "gap" and rows["b"]["identity_issuer"].startswith("NONE"), rows["b"]
assert code == 1
# A documented entry port is an exception; UNSET on a port inherits STRICT and is no exception.
nsd = {"items": [{"metadata": {"name": "ztd-data", "labels": {"istio-injection": "enabled"}}}]}
gw = {"app.kubernetes.io/name": "atls-gateway", "app.kubernetes.io/component": "ingress"}
code, rows = run({
    "namespaces": nsd,
    "deployments": {"items": [dep("ztd-data", "g", gw)]},
    "pods": {"items": [pod("ztd-data", "g", gw, True)]},
    "peerauthentications": {"items": [pa("istio-system", "default", "STRICT"),
                                      pa("ztd-data", "g", "STRICT", gw, {"8443": {"mode": "DISABLE"}, "9000": {"mode": "UNSET"}})]},
})
assert code == 0 and rows["g"]["status"] == "covered-with-port-exception" and rows["g"]["port_level_mtls"] == "8443:DISABLE", rows

# Judged on the running pod, not the template: an old replica outside the STRICT selector is a gap.
code, rows = run({
    "namespaces": ns,
    "deployments": {"items": [dep("d", "a", {"app": "a", "v": "2"})]},
    "pods": {"items": [pod("d", "a", {"app": "a", "v": "1"}, True)]},
    "peerauthentications": {"items": [pa("d", "s", "STRICT", {"v": "2"})]},
})
assert code == 1 and rows["a"]["status"] == "gap", rows["a"]

# The egress role of the same app gets no ingress exemption.
gwe = {"app.kubernetes.io/name": "atls-gateway", "app.kubernetes.io/component": "egress"}
code, rows = run({
    "namespaces": nsd,
    "deployments": {"items": [dep("ztd-data", "e", gwe)]},
    "pods": {"items": [pod("ztd-data", "e", gwe, True)]},
    "peerauthentications": {"items": [pa("istio-system", "default", "STRICT"),
                                      pa("ztd-data", "e", "STRICT", gwe, {"8443": {"mode": "DISABLE"}})]},
})
assert code == 1 and rows["e"]["status"] == "gap", rows

# A ClusterSPIFFEID of another controller class gives no identity.
other = json.loads(json.dumps(csid)); other["items"][0]["spec"]["className"] = "other"
code, rows = run({
    "namespaces": ns_plane, "clusterspiffeids": other,
    "deployments": {"items": [dep("d", "a", {"app": "a", "spire": "true"})]},
    "pods": {"items": [pod("d", "a", {"app": "a", "spire": "true"}, True)]},
    "peerauthentications": {"items": [pa("istio-system", "default", "STRICT")]},
})
assert code == 1 and rows["a"]["status"] == "gap", rows

# An empty Istio ConfigMap list is unusable input (exit 2).
code, _ = run({"istio-configmaps": {"items": []}})
assert code == 2, code

# An empty trust domain is unusable input (exit 2).
for empty in ("trustDomain:\n", 'trustDomain: ""\n', "trustDomain: ''\n"):
    code, _ = run({"istio-configmaps": {"items": [{"metadata": {"name": "istio"}, "data": {"mesh": empty}}]}})
    assert code == 2, (empty, code)

# A missing input file is incomplete (exit 2).
code, _ = run({"networkpolicies": None})
assert code == 2, code
print("ok")
