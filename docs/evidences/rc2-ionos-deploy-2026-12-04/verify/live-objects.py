#!/usr/bin/env python3
"""Compare a rendered chart with the live objects, read-only.

  live-objects.py <rendered.yaml> <kubeconfig> <namespace>

For every document of the render, the live object of the same apiVersion group, kind and name is
read with `kubectl get`, and every field the render sets under `spec`, `metadata.labels` and
`metadata.annotations` must be on the live object with the same value and type. A rendered empty
map or list must be empty on the live object too. Fields only the live object has (defaults,
status, what other controllers add) are not compared: this is a subset check.

Exit status: 0 every object carries the rendered fields; 1 at least one differs or is missing;
2 the check could not be made (usage, an unreadable or empty render, a kubectl failure).
Needs PyYAML and kubectl.
"""
import json
import subprocess
import sys

import yaml


def differences(want, have, path):
    if isinstance(want, dict):
        if not isinstance(have, dict):
            return [path]
        if not want:
            return [] if not have else [path + " (rendered empty, live not)"]
        return [d for k, v in want.items() for d in differences(v, have.get(k), path + "." + str(k))]
    if isinstance(want, list):
        if not isinstance(have, list) or len(have) != len(want):
            return [path]
        return [d for i, v in enumerate(want) for d in differences(v, have[i], path + "[" + str(i) + "]")]
    return [] if type(want) is type(have) and want == have else [path]


def main():
    if len(sys.argv) != 4:
        print(__doc__.split("\n\n")[1].strip(), file=sys.stderr)
        return 2
    rendered, kubeconfig, namespace = sys.argv[1:]
    try:
        with open(rendered) as stream:
            docs = [d for d in yaml.safe_load_all(stream) if d]
    except (OSError, yaml.YAMLError) as error:
        print("cannot read the render: " + str(error), file=sys.stderr)
        return 2
    if not docs:
        print("the render holds no object", file=sys.stderr)
        return 2
    status = 0
    for doc in docs:
        kind, name = doc["kind"], doc["metadata"]["name"]
        group = doc["apiVersion"].split("/")[0] if "/" in doc["apiVersion"] else ""
        resource = kind + ("." + group if group else "")
        ns = doc["metadata"].get("namespace", namespace)
        got = subprocess.run(["kubectl", "--kubeconfig", kubeconfig, "--request-timeout=20s", "-n", ns, "get",
                              resource, name, "-o", "json", "--show-managed-fields"], capture_output=True, text=True)
        if got.returncode:
            reason = got.stderr.strip().splitlines()[-1] if got.stderr.strip() else "kubectl exit " + str(got.returncode)
            if "NotFound" in got.stderr:
                print(f"{kind}/{name}: MISSING on the cluster")
                status = max(status, 1)
                continue
            print(f"{kind}/{name}: not read: {reason}", file=sys.stderr)
            return 2
        live = json.loads(got.stdout)
        meta = doc["metadata"]
        want = {"spec": doc.get("spec", {}), "labels": meta.get("labels") or {}, "annotations": meta.get("annotations") or {}}
        have = {"spec": live.get("spec", {}), "labels": live["metadata"].get("labels") or {},
                "annotations": live["metadata"].get("annotations") or {}}
        # An absent rendered map sets nothing, so it is not held against the live object.
        want = {k: v for k, v in want.items() if v}
        diff = differences(want, have, "")
        compared = ", ".join(f"{k} ({len(v)} top-level field(s))" for k, v in want.items())
        managers = ", ".join(sorted(f"{m['manager']}/{m['operation']} {m.get('time', '?')}"
                                    for m in live["metadata"].get("managedFields", [])))
        if diff:
            print(f"{kind}/{name}: DIFFERS at {', '.join(diff)}")
            status = max(status, 1)
        else:
            print(f"{kind}/{name}: the rendered {compared} are on the live object")
        print(f"  field managers (last write): {managers}")
    print(f"{len(docs)} object(s) of the render compared")
    return status


if __name__ == "__main__":
    sys.exit(main())
