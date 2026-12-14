# The dependency checks of a complete zone

`check.sh` runs, on one installed zone, the read-only dependency checks of
[the zone window](../../docs/environments/zone-window.md): each demonstrator component's `/readyz`
with every dependency `ok`, and the images and Helm releases the zone runs compared with the
`release-manifest.json` of a signed release. It writes nothing to the zone. It reads the cluster's
identity, its pods, its Helm releases and, through `kubectl port-forward` to each pod, the bodies of
`/readyz`.

```
gh release download <tag> -R <repository> -p 'release-manifest.json*' -D <manifest dir>
KUBE_CONTEXT=<context> EXPECTED_CLUSTER_UID=<kube-system UID> \
  scripts/verify-zone-dependencies/check.sh --manifest <manifest dir> [--out DIR]
```

On zone A, add the token path's images as known differences, with the release they come from:

```
KUBE_CONTEXT=<context> EXPECTED_CLUSTER_UID=<kube-system UID> \
  scripts/verify-zone-dependencies/check.sh --manifest <manifest dir> \
    --known deployment/helm/values/token-path/zone-a --known-release <known release dir>
```

An image is `KNOWN` only when a values file under `--known` pins its digest and that digest is an
image of the same name in the verified known release. The other cases pass or fail, and a single
`FAIL` gives exit 1. Exit 2 means the checks did not run: a wrong cluster, a manifest that does not
verify, a missing tool or argument.

The records go to `--out` (default `.dev/zone-dependencies-<context>`): `cases.md`, `verdict.txt`,
`environment.json` (the cluster, the release, the manifest's SHA-256, the known differences and this
tree's commit), `images.tsv`, `releases.tsv`, `pods.json`, `helm.json` and
`readyz/<namespace>.<pod>.<container>.{http,json}`. `pods.json` is the API server's full list of
every pod on the zone, environment values included, other projects' pods too: it stays local and is
never copied into the repository. The others hold no secret; copy the ones a record needs into
`docs/evidences/`.

## Limits

- A chart version other than the manifest's is listed, not judged: the zones are installed from the
  repository, whose charts carry their own `Chart.yaml` versions.
- Only containers with an HTTP readiness probe are read. Where the Istio sidecar rewrote the probe,
  the application's own probe is taken from the sidecar's `ISTIO_KUBE_APP_PROBERS`. A component that
  answers `/readyz` with a status code and no JSON body passes on the code alone.
- Images outside the demonstrator's repositories (`IMAGE_REPOSITORY_MATCH`) are counted, not judged.
- The manifests are verified with `--insecure-ignore-tlog=true`: the release workflow signs them with
  `--tlog-upload=false`, so no transparency log holds the signature.
- It was tested on kind only: readiness bodies with a dependency down, a `404`, a named port and a
  sidecar-rewritten probe; a wrong cluster UID; a tampered manifest; and a run without `--known`.
