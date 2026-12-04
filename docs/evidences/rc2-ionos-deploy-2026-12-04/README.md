# Release v0.1.0-rc.2 onto the IONOS cluster: ORCE, 4 Dec 2026

Release `v0.1.0-rc.2` (Fune5tiAtlas fork, revision `005164e5`, 23 images) put its ORCE image and chart
on the IONOS visualization cluster at 09:38:36 UTC, as Helm release `orce` revision 2 in namespace
`ztd-orce`. The deploy was automatic: the `Deploy to IONOS` workflow
(`.github/workflows/deploy-ionos.yml`) started when the release run for the tag finished, verified the
release's signed manifest and the ORCE image, and upgraded the release with the namespaced deployer
identity. This record adds what the zones' record of the same release
([`../rc2-zone-rollout-2026-12-04/`](../rc2-zone-rollout-2026-12-04/README.md)) left out: that record
neither touched nor read the IONOS cluster, and its image table lists `orce` as not running on any
cluster read.

Nothing on the cluster was changed for this record. The cluster was read with `get` and `list` only,
at 22:00 UTC on 4 Dec, more than twelve hours after the deploy.

## Release and image trust

The same checks twice: by the pipeline before it deployed ([`deploy-run.log`](deploy-run.log)), and
again for this record from a workstation ([`verify/cosign.txt`](verify/cosign.txt)), with cosign
v2.6.2 from `scripts/tools/pins.env` (binary checked against its pinned SHA-256) and the committed key
`docs/contracts/keys/interim-cosign.pub`.

| Check | Pipeline, 09:38 UTC | Repeated, 22:02 UTC |
|---|---|---|
| `release-manifest.json.sig` verifies for `release-manifest.json` (`cosign verify-blob`) | `Verified OK` | `Verified OK` |
| The manifest is for tag `v0.1.0-rc.2`, and its revision is the commit the release run built | passed (the step fails otherwise) | tag `v0.1.0-rc.2`, revision `005164e5faa8969de9e1d0e4297e39a91bf49de1`, key `docs/contracts/keys/interim-cosign.pub` |
| Chart `orce-0.1.0-rc.2.tgz` has the SHA-256 the manifest lists (`6b15cd6c…24eb06`) | `OK` | equal |
| ORCE image `ghcr.io/fune5tiatlas/facis-zero-trust-demonstrator/orce@sha256:340a1d55…69a4b9`, the digest the manifest lists, is signed by the key (`cosign verify`) | verified | verified |
| The image's SBOM and mock-attestation attestations are signed by the key (`cosign verify-attestation`) | not part of the deploy workflow | both verified |

Both runs skip the transparency log (`--insecure-ignore-tlog=true`), as every check with the interim
key does.

## The deploy

| | |
|---|---|
| Trigger | `workflow_run`: the `Release` run for the pushed tag `v0.1.0-rc.2` ended in success at 09:38:11; the deploy run started at 09:38:15. No one dispatched it by hand |
| Run | `Deploy to IONOS` 47308377013, from the fork's `main` at `3b3f03df`; job `Deploy ORCE to IONOS` 09:38:25 to 09:39:19, every step passed |
| Identity | the deployer kubeconfig of the protected environment `ionos` (`deployment/ci/ionos-deployer.yaml`); Helm 4.3.0, release storage in ConfigMaps |
| Command | `helm upgrade --install orce orce-0.1.0-rc.2.tgz --namespace ztd-orce --rollback-on-failure --wait --timeout 10m --reset-then-reuse-values --set-string image.repository=… --set-string image.digest=…`, repository and digest taken from the verified manifest. No `--take-ownership`, no `--force-conflicts` |
| Result | `Release "orce" has been upgraded`, revision 1 (`orce-0.1.0-rc.1`) → 2 (`orce-0.1.0-rc.2`), `deployed`, 38 s |
| Image | `sha256:d365173a…` (rc.1) → `sha256:340a1d55…` (rc.2) |
| Smoke test | rollout complete; the Deployment's image and the running pod's image ID are the release's digest; the public host answered 2xx over HTTPS with a certificate curl accepts |

Rollback target: revision 1. It was not needed.

## Read-back, 22:00 UTC

[`verify/readback.txt`](verify/readback.txt) and [`verify/live-objects.txt`](verify/live-objects.txt).

| | Result |
|---|---|
| Release history | 1 `superseded` (`orce-0.1.0-rc.1`, 3 Dec 17:52:01), 2 `deployed` (`orce-0.1.0-rc.2`, 4 Dec 09:38:36) |
| Stored manifest | four objects (Deployment, Service, Ingress, NetworkPolicy), no hook, no Secret; equal to what the verified chart renders with the release's stored values (`image.repository` and `image.digest`, nothing else) |
| Live objects | every field the chart renders is on the live object, for all four ([`verify/live-objects.py`](verify/live-objects.py)); Helm is the server-side-apply owner of the Deployment's image field since 09:38:39 |
| Deployment | generation 6, observed; 1/1 ready; image `…/orce@sha256:340a1d55f367ba9b9388029cf2fe165be63f8fcaa3a0b25db094c4f78869a4b9` |
| Pod | `Running`, 1/1 ready, 0 restarts, image ID the same digest |
| Public host | HTTP 200 over HTTPS, certificate accepted |

With the 13 images the zones' record counts, 14 of the 23 images of the release run by their release
digest on the three clusters.

## Not part of the deploy: the node restarted at 11:38 to 11:49 UTC

The pod that runs now is not the one the deploy started. It belongs to the same ReplicaSet (Deployment
revision 6, created 09:38:39) but was created at 11:38:20 and started at 11:49:08, the second at which
the cluster's only node became `Ready` again; the 14 pods of that node, in seven namespaces, all
started between 11:49:08 and 11:49:12. ORCE was therefore not served for about eleven minutes two
hours after the deploy, for a reason outside the release. No event was left in the namespace at
22:00, so the cause was not read. The replacement pod runs the same digest.

## The release before it

Revision 1 is the first deploy from a tag, `v0.1.0-rc.1` on 3 Dec, which adopted the ORCE objects
that had been applied by hand since September. The automatic run for that tag (17:46) deployed nothing:
the `ionos` environment had no deployer kubeconfig yet. Two dispatches by hand with adoption (17:47,
17:49) failed and removed their own release again: server-side apply reported conflicts with the
field managers of the hand-applied objects (`kubectl-client-side-apply`, then `before-first-apply`) on
the NetworkPolicy's `.spec.ingress` and on the Deployment's image, and `--take-ownership` alone does
not take a field from another manager. The workflow then gained `--force-conflicts` for the adoption
(`3b3f03df`), and the third dispatch (17:51, run 47167173788) installed revision 1 after the same
manifest and image verification. Revision 2 above needed neither flag.

## What this record does not show

- An admission decision on the cluster. The namespace `ztd-orce` does not carry the
  `facis.ztd/admission-proof` label, and no admission check was read; the signature was checked by
  the pipeline before the deploy and again here, not by the cluster.
- The other 22 images of the release on this cluster: only ORCE is deployed to it from the release.
- The second ORCE of the cluster (`xfsc-orce-dev`), which is not part of the release and was not read
  beyond its pod's start time.
- Anything about the telemetry feed: ORCE reads no feed on this cluster yet.
