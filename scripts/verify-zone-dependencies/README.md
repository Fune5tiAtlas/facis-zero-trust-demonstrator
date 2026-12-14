# The dependency checks of a complete zone

`check.sh` runs, on one installed zone, the read-only dependency checks of
[the zone window](../../docs/environments/zone-window.md): each component ready with every
dependency `ok`, and the images and Helm releases the zone runs compared with the
`release-manifest.json` of a signed release. It writes nothing to the zone. It reads the cluster's
identity, its namespaces, pods, workloads and Helm releases and, through `kubectl port-forward` to
each pod, the bodies of the readiness endpoints.

```
gh release download <tag> -R <repository> -p 'release-manifest.json*' -D <manifest dir>
KUBE_CONTEXT=<context> EXPECTED_CLUSTER_UID=<kube-system UID> \
  scripts/verify-zone-dependencies/check.sh --manifest <manifest dir> --tag <tag> \
    [--namespaces <namespace>,...] [--out DIR]
```

`--namespaces` names the project's namespaces that carry no `ztd.facis.io/plane` label. On zone A
these are `ztd-system` (the umbrella release `ztd`), `gatekeeper-system` (Gatekeeper and the
admission provider), `argocd` (`scripts/argocd/install.sh`) and the admission proofs' `ztd-adm-001`
and `ztd-adm-002`. Zone A also adds the token path's images as known differences, with the release
they come from, the namespace they run in and the releases whose pins count:

```
KUBE_CONTEXT=<context> EXPECTED_CLUSTER_UID=<kube-system UID> \
  scripts/verify-zone-dependencies/check.sh --manifest <manifest dir> --tag v0.1.0-rc.5 \
    --namespaces ztd-system,gatekeeper-system,argocd,ztd-adm-001,ztd-adm-002 \
    --known deployment/helm/values/token-path/zone-a \
    --known-release <known release dir> --known-tag v0.1.0-rc.2 --known-namespace ztd-data \
    --known-releases ztd-postgres,ztd-connector,ztd-token-store,ztd-resource,ztd-participant
```

On zone B they are the same five, `ztd-train` (TSPA and the zone manager), `ztd-m3-b` (the aTLS
gateway) and `ztd-wallet` (the OCM wallet's edge):

```
KUBE_CONTEXT=<context> EXPECTED_CLUSTER_UID=<kube-system UID> \
  scripts/verify-zone-dependencies/check.sh --manifest <manifest dir> --tag v0.1.0-rc.5 \
    --namespaces ztd-system,gatekeeper-system,argocd,ztd-adm-001,ztd-adm-002,ztd-train,ztd-m3-b,ztd-wallet
```

Before a run, list the zone's namespaces (`kubectl get namespaces --show-labels`): a project
namespace with no label that these lists miss is added to `--namespaces`, and one they name that
the zone no longer has is left out (it fails 1c). One left out fails the run
when a pod there runs an image of the demonstrator's repository, or a release there is of a chart of
the reference release (below).

## What is the project's

The project's namespaces are those labelled `ztd.facis.io/plane` (the umbrella's plane namespaces)
and those `--namespaces` names, each of which must exist. Every pod, Helm release and workload in
them is judged, whatever its image or chart. Outside them nothing is judged or named: the pods and
releases there are counted. A pod not finished outside them whose image's repository holds
`IMAGE_REPOSITORY_MATCH`, or a release outside them of a chart of the reference release, fails the
run: a project namespace left out of `--namespaces`, most likely. Their namespaces are printed on
the terminal, not recorded.

## What is judged

- **Images:** every container of every pod not finished, init and ephemeral containers included.
  - A container of a workload that a Helm release of the project's namespaces declares must run
    exactly the image that release declares for it (`helm get manifest`, read only; the workload is
    the pod's controller, a ReplicaSet taken as its Deployment, a Job `<name>-<digits>` as its
    CronJob). An image swapped after the install, for a third-party one or another of the
    release's, fails, and so does a container the release does not declare in that workload, but
    for those the Istio injector adds (`istio-proxy`, `istio-init`, `istio-validation`) and
    ephemeral ones. The image is then judged as below.
  - A demonstrator image is one whose repository holds `IMAGE_REPOSITORY_MATCH`, or whose name is
    that of an image of the reference release. It must run the digest of the image of the same name
    in the reference manifest.
  - A mirror of an upstream image (the TSA's `nats` and `tsa-policy`): a demonstrator image whose
    name is no image of the reference release passes at a digest that
    `deployment/helm/<chart>/values.yaml` of the commit checked out pins for it, and only there.
  - Any other image must be referenced by digest and run that digest, as admission requires
    (`ADM-NOT-DIGEST`, [deployment/admission](../../deployment/admission)).
  - A container that runs no image yet (a pending pod, an image not pulled) fails. Finished pods are
    listed, not judged.
- **Known differences:** a demonstrator image is `KNOWN` when all of these hold:
  - a values file of one of `--known-releases` (`<release>.yaml` under `--known`) pins its digest for
    that image name;
  - the pod belongs to that release (`app.kubernetes.io/instance`) and runs in `--known-namespace`;
  - the digest is an image of the same name in the verified known release.

  Pins in comments do not count. A release of the same name in another namespace, and a release
  with a values file that `--known-releases` does not name, get no known difference.
- **Releases:** every Helm release of the project's namespaces that `helm list` shows (any status
  but `uninstalled`) must be `deployed`, and at least one
  must be of a chart of the reference release. For those, the chart version is listed, not judged.
- **Readiness:** every container of a pod not finished, native sidecars (init containers with
  `restartPolicy: Always`) included; init containers that ran to completion are not.
  - A pod that is not running fails.
  - A demonstrator container, or one its release declares a demonstrator image for, with an HTTP
    readiness probe is read with a GET of the probe's own path, port and scheme; a path that does
    not start with `/`, or holds a space or a control character (a trailing newline included),
    fails unread. The read must complete (curl exit 0) with `200`. A body that is one JSON object
    must not say `ready: false` or `draining`, name a dependency `down`, or give a check other than
    `ok` (or `true`); a body that starts with `{` or `[` (after any space or byte order mark) and is
    not one JSON object fails. Behind the Istio sidecar, the application's probe comes from the
    sidecar's `ISTIO_KUBE_APP_PROBERS`.
  - Any other container (no HTTP probe, a TCP, gRPC or exec probe, another image) must be ready by
    the kubelet; a native sidecar's readiness comes from the init container statuses.
- **Workloads:** every Deployment, StatefulSet and DaemonSet of the project's namespaces has all its
  desired replicas ready.

## Manifests, exit status and records

Each manifest and its signature are copied first; the copies are what is verified, read and
hashed. Each must verify with cosign and carry the tag given for it. The key is the one the manifest
names, among the committed release keys as the release workflow allows them, or the interim key
when it names none; `PUBLIC_KEY` replaces it.

`check.sh` needs bash 5 or later (macOS's `/bin/bash` is 3.2: run it with Homebrew's bash), `kubectl`,
`helm` (3 or 4), `jq`, `curl`, `cosign`, `git` and `python3` with PyYAML. The charts' pins are read
from `deployment/helm/<chart>/values.yaml` as committed at the tree's HEAD (`yaml-images.py`), and
`environment.json` records the tree's commit: run it from the tree the zone was installed from.

Exit 0: every case passed. Exit 1: at least one `FAIL`. Exit 2: the checks did not run or did not
complete (a wrong cluster, a manifest refused, a missing tool or argument, a read that failed, any
stop before the records were written), and nothing is written to `--out`.

The records go to `--out` (default `.dev/zone-dependencies-<context>`), written only when the run
completes:

- `cases.md` and `verdict.txt`;
- `environment.json`: the cluster, the project's namespaces, both releases' tags and manifest
  SHA-256s, the known namespace and releases, this tree's commit and whether it was clean, the
  tools' versions;
- `images.tsv`, `releases.tsv`, `workloads.tsv`, `known.jsonl` and `chart-pins.jsonl` (the digests
  the charts pin, as `yaml-images.py` read them);
- `readyz/<namespace>.<pod>.<container>.{http,body}`;
- the marker `.zone-dependencies`.

An `--out` that is not empty is replaced only when it holds that marker; anything else is refused.
The namespace, pod and Helm lists the cases are read from never reach `--out`. They hold every pod's
environment and other projects' names, and stay in a temporary directory removed at exit. Paths in
the records are relative to the repository, or only their last part when outside it. Images are
recorded without their registry host. kubectl's own error text goes to the terminal, not to the
records.

`check_test.sh` runs the cases against a stand-in `kubectl` and `helm` and two manifests signed with
a throwaway key. It needs bash 5, `jq`, `curl`, `cosign`, `openssl`, `git` and `python3` with
PyYAML, and no cluster.
The `Zone dependency checks` job of `ci.yml` runs it, and `Release charts` waits for that job.

## Departures and limits

- The decision of 11 December names each component's `/readyz`. The check asks the path of the
  component's own readiness probe (`/readyz`, `/health`, `/healthz`, …): a component with no
  `/readyz` would otherwise fail on a `404`. A demonstrator container without an HTTP readiness
  probe is judged by the kubelet's readiness alone, and a body that is not a JSON object passes on
  the status code alone. The probe's `httpHeaders` and `host` are not sent.
- An HTTPS probe is read without checking the certificate, as the kubelet reads it. The read uses no
  curl configuration file and no proxy, every connection is pinned to the port-forward, and the
  path is sent as the probe names it.
- Helm never lists a release in status `unknown` (no `helm list` flag selects it), so such a release
  is not judged.
- The running digest is the one the kubelet reports (`imageID`). Where a node holds the same image
  under more than one digest (an index and a platform manifest), it can report another digest than
  the one referenced: a FAIL to read by hand, never a PASS the zone has not earned.
- A chart version other than the manifest's is listed, not judged: the zones are installed from the
  repository, whose charts carry their own `Chart.yaml` versions.
- The manifests are verified with `--insecure-ignore-tlog=true`: the release workflow signs them with
  `--tlog-upload=false`, so no transparency log holds the signature.
- `--known` reads pins written as `image: {repository: ..., digest: "sha256:..."}` on one line, as the
  zone A values write them. Every `<release>.yaml` under `--known` counts, in subdirectories too.
- Membership is by namespace. A project namespace with no `ztd.facis.io/plane` label is judged only
  when `--namespaces` names it; one left out is caught only when a pod there runs an image of the
  demonstrator's repository or a release there is of a chart of the reference release; a namespace
  running only third-party images is not caught.
- The image a release declares is what the zone's values chose: a third-party image chosen there is
  judged as third-party. The containers of a workload no release's manifest declares are judged by
  their image alone: those of Helm hooks (`helm get manifest` does not hold them) and of any
  workload made by hand. The Istio injector's containers are taken as added by the zones' webhook.
