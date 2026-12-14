"""The images the YAML of the repository and of the zone's Helm releases declare, one JSON object per
line, for check.sh.

  python3 yaml-images.py pins VALUES_FILE...
    {"chart", "name", "digest"} for every image a chart's values.yaml pins by digest: a mapping
    with a string "repository" and a "sha256:" digest. chart is the values file's directory, name
    the repository's last part. check.sh takes a demonstrator image that is no image of the release
    (a mirror, such as the TSA's nats and tsa-policy) only at a digest pinned here.

  python3 yaml-images.py manifest RELEASE NAMESPACE < manifest
    {"release", "namespace", "kind", "workload", "container", "image"} for every container and init
    container of the workloads (Deployment, StatefulSet, DaemonSet, Job, CronJob, Pod) in the
    manifest `helm get manifest` prints; namespace is the object's own, else the release's.
"""
import json, os, sys
import yaml

WORKLOADS = {"Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "Pod"}


def pins(node, chart):
    if isinstance(node, dict):
        repository, digest = node.get("repository"), node.get("digest")
        if isinstance(repository, str) and repository and isinstance(digest, str) and digest.startswith("sha256:"):
            yield {"chart": chart, "name": repository.rstrip("/").split("/")[-1], "digest": digest}
        for v in node.values():
            yield from pins(v, chart)
    elif isinstance(node, list):
        for v in node:
            yield from pins(v, chart)


def manifest(release, namespace, stream):
    for doc in yaml.safe_load_all(stream):
        if not isinstance(doc, dict) or doc.get("kind") not in WORKLOADS:
            continue
        meta = doc.get("metadata") or {}
        spec = doc.get("spec") or {}
        if doc["kind"] == "CronJob":
            spec = (spec.get("jobTemplate") or {}).get("spec") or {}
        if doc["kind"] != "Pod":
            spec = ((spec.get("template") or {}).get("spec")) or {}
        for c in (spec.get("initContainers") or []) + (spec.get("containers") or []):
            yield {"release": release, "namespace": meta.get("namespace") or namespace, "kind": doc["kind"],
                   "workload": meta.get("name", ""), "container": c.get("name", ""), "image": c.get("image", "")}


def main(argv):
    if len(argv) >= 2 and argv[0] == "pins":
        for path in argv[1:]:
            with open(path) as f:
                data = yaml.safe_load(f)
            for p in pins(data, os.path.basename(os.path.dirname(path))):
                print(json.dumps(p, sort_keys=True))
    elif len(argv) == 3 and argv[0] == "manifest":
        for d in manifest(argv[1], argv[2], sys.stdin):
            print(json.dumps(d, sort_keys=True))
    else:
        sys.exit("usage: yaml-images.py pins VALUES_FILE... | manifest RELEASE NAMESPACE < manifest")


if __name__ == "__main__":
    main(sys.argv[1:])
