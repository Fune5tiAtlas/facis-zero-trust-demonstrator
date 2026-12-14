# The dependency checks of a complete zone

`check.sh` runs, on one installed zone, the read-only dependency checks of
[the zone window](../../docs/environments/zone-window.md): each demonstrator component ready with
every dependency `ok`, and the images and Helm releases the zone runs compared with the
`release-manifest.json` of a signed release. It writes nothing to the zone. It reads the cluster's
identity, its pods, workloads and Helm releases and, through `kubectl port-forward` to each pod, the
bodies of the readiness endpoints.

```
gh release download <tag> -R <repository> -p 'release-manifest.json*' -D <manifest dir>
KUBE_CONTEXT=<context> EXPECTED_CLUSTER_UID=<kube-system UID> \
  scripts/verify-zone-dependencies/check.sh --manifest <manifest dir> --tag <tag> [--out DIR]
```

On zone A, add the token path's images as known differences, with the release they come from:

```
KUBE_CONTEXT=<context> EXPECTED_CLUSTER_UID=<kube-system UID> \
  scripts/verify-zone-dependencies/check.sh --manifest <manifest dir> --tag v0.1.0-rc.5 \
    --known deployment/helm/values/token-path/zone-a \
    --known-release <known release dir> --known-tag v0.1.0-rc.2
```

An image is `KNOWN` only when a values file under `--known` pins its digest for that image name, the
pod belongs to the release that file installs (the file's name, matched against the pod's
`app.kubernetes.io/instance`), and the digest is an image of the same name in the verified known
release. Pins in comments do not count.

Each manifest must verify with cosign and carry the tag given for it. The key is the one the
manifest names, among the committed release keys as the release workflow allows them, or the
interim key when it names none; `PUBLIC_KEY` replaces it.

What is judged:

- **Images:** every demonstrator container (`IMAGE_REPOSITORY_MATCH`, init containers included) of
  every pod not finished. A container that runs no image yet (a pending pod, an image not pulled)
  fails. Finished pods are listed, not judged; other images are counted.
- **Releases:** the Helm releases of the reference release's charts must be `deployed`, and there
  must be at least one. Their chart version is listed, not judged. Other releases are counted, never
  named.
- **Readiness:** every demonstrator container of a pod not finished. A pod that is not running
  fails. Where the container has an HTTP readiness probe, a GET of the probe's own path, port and
  scheme must answer `200`, and a JSON object body must not say `ready: false` or `draining`, name a
  dependency `down`, or give a check other than `ok` (or `true`). Without one (no probe, or a TCP,
  gRPC or exec probe) the kubelet must say the container is ready. Behind the Istio sidecar (a
  container, or an init container with native sidecars) the application's probe comes from the
  sidecar's `ISTIO_KUBE_APP_PROBERS`.
- **Workloads:** every Deployment, StatefulSet and DaemonSet running a demonstrator image has all
  its desired replicas ready.

Exit 0: every case passed. Exit 1: at least one `FAIL`. Exit 2: the checks did not run or did not
complete (a wrong cluster, a manifest refused, a missing tool or argument, a read that failed), and
nothing is written to `--out`.

The records go to `--out` (default `.dev/zone-dependencies-<context>`), written only when the run
completes: `cases.md`, `verdict.txt`, `environment.json` (the cluster, both releases' tags and
manifest SHA-256s, this tree's commit and whether it was clean, the tools' versions), `images.tsv`,
`releases.tsv`, `workloads.tsv`, `known.jsonl` and `readyz/<namespace>.<pod>.<container>.{http,body}`,
plus the marker `.zone-dependencies`. An `--out` that is not empty is replaced only when it holds that
marker; anything else is refused. The pod and Helm lists the cases are read from never reach
`--out`: they hold every pod's environment and other projects' releases, and stay in a temporary
directory removed at exit. Paths in the records are relative to the repository, or only their last
part when outside it; images are recorded without their registry host; kubectl's own error text
goes to the terminal, not to the records.

`check_test.sh` runs the cases against a stand-in `kubectl` and `helm` and two manifests signed with
a throwaway key. It needs `jq`, `curl`, `cosign`, `openssl`, `git` and `python3`, and no cluster.

## Departures and limits

- The decision of 11 December names each component's `/readyz`. The check asks the path of the
  component's own readiness probe (`/readyz`, `/health`, `/healthz`, …): a component with no
  `/readyz` would otherwise fail on a `404`. A container without an HTTP readiness probe is judged
  by the kubelet's readiness alone, and a body that is not a JSON object passes on the status code
  alone. The probe's `httpHeaders` and `host` are not sent.
- An HTTPS probe is read without checking the certificate, as the kubelet reads it.
- A chart version other than the manifest's is listed, not judged: the zones are installed from the
  repository, whose charts carry their own `Chart.yaml` versions.
- The manifests are verified with `--insecure-ignore-tlog=true`: the release workflow signs them with
  `--tlog-upload=false`, so no transparency log holds the signature.
- `--known` reads pins written as `image: {repository: ..., digest: "sha256:..."}` on one line, as the
  zone A values write them.
