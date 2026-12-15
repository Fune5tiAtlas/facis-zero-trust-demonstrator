"""What the repository's YAML and the zone's Helm releases say about images, for check.sh. One JSON
object per line unless said otherwise.

  python3 yaml-images.py pins VALUES_FILE...
    {"chart", "name", "digest"} for every image a chart's values.yaml pins by digest: a mapping
    with a string "repository" and a "sha256:" digest. chart is the values file's directory, name
    the repository's last part. check.sh takes a demonstrator image that is no image of the release
    (a mirror, such as the TSA's nats and tsa-policy) only at a digest its own chart pins here.

  python3 yaml-images.py digests ROOT FILE...
    {"digest", "file"} for every sha256 digest the files hold outside comments, whatever form the
    pin takes (a reference, a repository and digest, a tag@digest). A FILE is read under ROOT
    unless absolute; file is the path from ROOT.
    check.sh takes an image that is not the demonstrator's only at a digest pinned here.

  python3 yaml-images.py image-defaults VALUES_FILE
    One JSON document, a values file: the chart's own image repositories at the paths its
    values.yaml gives them (a "repository" holding a "/" in a mapping with a "digest" or a "tag", a
    string "image" holding a "/"), and the "sha256:" digest beside such a repository, through
    mappings only (Helm replaces a list whole). Given after a release's own values, it puts back the
    chart's image names, and the digests the chart pins; the release's digest stays where the chart
    pins none beside the repository (a string "image" is the chart's whole reference).

  python3 yaml-images.py zone UMBRELLA_VALUES ZONE_FILE
    One JSON object: {"planes": [...], "proxyImages": {namespace: image}}, the plane namespaces the
    umbrella labels on that zone (planes.management, planes.data, planes.extra, the zone file over
    the umbrella's defaults) and the proxy image each namespace of mesh.namespaceProxyImages takes.

  python3 yaml-images.py istio ISTIOD_VALUES
    One JSON object: {"proxy": image, "proxyInit": image}, the injected images istiod's values pin
    (global.proxy.image, global.proxy_init.image).

  python3 yaml-images.py manifest RELEASE NAMESPACE < manifest
    {"release", "releaseNamespace", "namespace", "kind", "workload", "container", "role", "image"}
    for every container and init container of the workloads (Deployment, StatefulSet, DaemonSet,
    Job, CronJob, Pod) in the manifest `helm get manifest`, `helm get hooks` or `helm template`
    prints; releaseNamespace is NAMESPACE, namespace the object's own, else the release's; role is
    main (a container), sidecar (an init container with restartPolicy Always) or init.

  python3 yaml-images.py value VALUES_FILE KEY...
    One line: the string at that path of keys, else nothing (a values file may hold secrets: only
    that string is printed).
"""
import json, os, re, sys
import yaml

WORKLOADS = {"Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "Pod"}
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
COMMENT = re.compile(r"(^|\s)#.*$")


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


def digests(root, path):
    """Every sha256 digest a file holds outside a comment (from a # at the start of a line or after a
    space): pins are written as references, as repository and digest, or as tag@digest."""
    full = path if os.path.isabs(path) else os.path.join(root, path)
    with open(full, encoding="utf-8", errors="replace") as f:
        lines = f.read().splitlines()
    rel = os.path.relpath(full, root)
    for line in lines:
        for m in DIGEST.finditer(COMMENT.sub("", line)):
            yield {"digest": m.group(0), "file": rel}


def image_defaults(node):
    """The image repositories of a values tree, through mappings only; None when there are none. A
    "repository" counts in a mapping that also has a "digest" or a "tag" (a policy bundle's
    repository, with a "ref", does not)."""
    if not isinstance(node, dict):
        return None
    out = {}
    for k, v in node.items():
        if (k == "repository" and isinstance(v, str) and "/" in v and "://" not in v
                and ("digest" in node or "tag" in node)):
            out[k] = v
            digest = node.get("digest")
            if isinstance(digest, str) and DIGEST.fullmatch(digest):
                out["digest"] = digest
        elif k == "image" and isinstance(v, str) and "/" in v and "://" not in v:
            out[k] = v
        else:
            sub = image_defaults(v)
            if sub:
                out[k] = sub
    return out or None


def get(doc, *keys):
    for k in keys:
        if not isinstance(doc, dict):
            return None
        doc = doc.get(k)
    return doc


def zone(umbrella, zone_file):
    planes = []
    for plane in ("management", "data"):
        ns = get(zone_file, "planes", plane, "namespace") or get(umbrella, "planes", plane, "namespace")
        if ns:
            planes.append(ns)
    extra = get(zone_file, "planes", "extra")
    if extra is None:
        extra = get(umbrella, "planes", "extra")
    planes += [e["name"] for e in extra or [] if isinstance(e, dict) and e.get("name")]
    proxies = get(zone_file, "mesh", "namespaceProxyImages") or {}
    return {"planes": sorted(set(planes)), "proxyImages": {k: v for k, v in proxies.items() if isinstance(v, str)}}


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
        roles = [("sidecar" if isinstance(c, dict) and c.get("restartPolicy") == "Always" else "init", c)
                 for c in spec.get("initContainers") or []] + [("main", c) for c in spec.get("containers") or []]
        for role, c in roles:
            if not isinstance(c, dict):
                continue
            yield {"release": release, "releaseNamespace": namespace, "namespace": meta.get("namespace") or namespace,
                   "kind": doc["kind"], "workload": meta.get("name", ""), "container": c.get("name", ""),
                   "role": role, "image": c.get("image") or ""}


def load(path):
    with open(path) as f:
        return yaml.safe_load(f)


def main(argv):
    mode, args = (argv[0], argv[1:]) if argv else ("", [])
    if mode == "pins" and args:
        for path in args:
            for p in pins(load(path), os.path.basename(os.path.dirname(path))):
                print(json.dumps(p, sort_keys=True))
    elif mode == "digests" and len(args) >= 2:
        for path in args[1:]:
            for d in digests(args[0], path):
                print(json.dumps(d, sort_keys=True))
    elif mode == "image-defaults" and len(args) == 1:
        print(json.dumps(image_defaults(load(args[0])) or {}, sort_keys=True))
    elif mode == "zone" and len(args) == 2:
        print(json.dumps(zone(load(args[0]) or {}, load(args[1]) or {}), sort_keys=True))
    elif mode == "istio" and len(args) == 1:
        doc = load(args[0]) or {}
        print(json.dumps({"proxy": get(doc, "global", "proxy", "image") or "",
                          "proxyInit": get(doc, "global", "proxy_init", "image") or ""}, sort_keys=True))
    elif mode == "value" and len(args) >= 2:
        v = get(load(args[0]), *args[1:])
        if isinstance(v, str):
            print(v)
    elif mode == "manifest" and len(args) == 2:
        for d in manifest(args[0], args[1], sys.stdin):
            print(json.dumps(d, sort_keys=True))
    else:
        sys.exit("usage: yaml-images.py pins VALUES_FILE... | digests ROOT FILE... | image-defaults VALUES_FILE"
                 " | zone UMBRELLA_VALUES ZONE_FILE | istio ISTIOD_VALUES | value VALUES_FILE KEY..."
                 " | manifest RELEASE NAMESPACE < manifest")


if __name__ == "__main__":
    main(sys.argv[1:])
