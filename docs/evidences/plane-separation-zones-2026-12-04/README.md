# Plane-separation verifier on zone A and zone B, for ZT-49 (2026-12-04)

`scripts/verify-plane-separation/verify.sh`, run once per zone, one after the other, from a workstation
(Darwin arm64; bash 5.3, kubectl v1.35.0, helm v4.1.3, istioctl 1.31.1, `/usr/bin/python3` with PyYAML).
Commit `005164e5` (`feat/zt49-zones`), tree clean for both runs. The trust domains are the final ones
(`zone-a.trust.facis.cloud`, `zone-b.trust.facis.cloud`). Nothing was installed, upgraded, rolled back or
uninstalled.

```bash
KUBECONFIG=<zone kubeconfig> KUBE_CONTEXT=zerotrust-<a|b> ZTD_CONFIRM_CLUSTER=zerotrust-<a|b> \
ZONE_VALUES=deployment/helm/ztd/zones/zone-<a|b>.yaml ZTD_EVIDENCE_DIR=<run directory> \
  scripts/verify-plane-separation/verify.sh
```

| Zone | Run | Start - end (UTC) | Exit | Matrix lines: pass / fail / n/a / declared | Failed checks |
|---|---|---|---|---|---|
| A (`zerotrust-a`) | `r07c1ce4e` | 00:08:54 - 01:05:35 | 17 | 120 / 4 / 14 / 3 | 17 ([below](#zone-a)) |
| B (`zerotrust-b`) | `r08c62d2d` | 01:07:16 - 01:20:07 | 1 | 40 / 0 / 6 / 1 | 1 ([below](#zone-b)) |

Each zone's record is the verifier's own three files, as written: [`zone-a/`](zone-a/) and
[`zone-b/`](zone-b/) (`evidence.md`, `matrix.csv`, `environment.json`). Every cluster address is
`<address>` (the verifier's masking); the workstation path of the repository is written `<repository>`.

## The temporary change to the admission policy

The verifier creates its proxy-less probes with the capture validation removed from the
`ValidatingAdmissionPolicy` `proxy-takes-spire-socket` (an object of the `zone-policy` release) and puts
it back (`capture_lift_create`, `scripts/lib/probe.sh`). The project lead approved that for these runs,
for up to about 45 s per zone. The policy was read once a second beside each run
([`zone-a/policy-window.txt`](zone-a/policy-window.txt), [`zone-b/policy-window.txt`](zone-b/policy-window.txt)):

| Zone | Last read with the validation | First read without | Last read without | First read with it again | Window |
|---|---|---|---|---|---|
| A | 00:11:26 (generation 29) | 00:11:27 (30) | 00:11:35 (30) | 00:11:37 (31) | under 11 s |
| B | 01:09:04 (generation 25) | 01:09:06 (26) | 01:09:15 (26) | 01:09:17 (27) | under 13 s |

Both runs checked five refusals in a row after the restore (the check passed on both zones). Before each
run the object was saved (`kubectl get -o yaml`, kept outside the repository). After each run:

- the live `.spec` equals the saved one (`diff` of `jq -S .spec`: no difference), so the saved copy was
  not needed; its field managers are `helm` and `validatingadmissionpolicy-status`. Zone A's object
  also carried a `kubectl-patch` manager before the run, left by an earlier change; it no longer does;
- no pod was created on either zone between the run's start and the check after it other than the
  run's own (`kubectl get pods -A` by creation time);
- no object labelled `app.kubernetes.io/part-of=verify-plane-separation` remains;
- `helm list -A`: every release has the revision, status and update time it had before;
- every NetworkPolicy, CiliumNetworkPolicy, CiliumClusterwideNetworkPolicy, AuthorizationPolicy and
  PeerAuthentication has the UID and resourceVersion it had before (99 objects on zone A, 135 on B).

On zone B, Gatekeeper's image-verification provider was warmed first with three server-side dry runs of
the verifier's image (`kubectl run --dry-run=server` in `ztd-network-check`; nothing created).

## Zone A

17 failed checks, in three groups:

1. **The umbrella did not render (1 + 8 checks).** The worktree held no built chart dependencies
   (`deployment/helm/ztd/charts/`, git-ignored), so `helm template` stopped, and the eight allow-matrix
   rows were then reported without their rendered NetworkPolicy pair. A workstation fault, not the
   zone's: the dependencies were put in place (the pinned Gatekeeper chart's digest checked against
   `scripts/tools/pins.env`) before zone B's run, whose umbrella rendered.
2. **Callers not scheduled (4 checks).** The verifier places a row's callers on one node other than the
   destination's (`other_node`); with three data-plane namespaces (`tenant-a`, `tenant-b`, `ztd-data`)
   that put most of them on node `…-fztmf`, which reached 99 % of its allocatable CPU in requests. Seven
   pods stayed `Pending` (`Insufficient cpu`): `mesh-prober-1` in `tenant-a`, `tenant-b`, `ztd-data` and
   `ztd-mgmt`, and `token-store-to-openbao-impostor`, `token-store-to-openbao-unlabelled`,
   `train-writer-to-openbao-caller` in `ztd-data`.
3. **Four probes without a result (4 matrix lines `fail`)**, the probes of those pods:
   `error(no exit code)`, "pod … does not have a host assigned". They show nothing either way.

Every other line held: 8 legitimate callers served over mutual TLS and counted to the destination's
SPIFFE ID, 5 impostors refused 403 with a denial line naming both identities, 81 network-layer refusals
each with Hubble's `Policy denied DROPPED` line, 26 mesh-layer refusals behind probe-scoped openings
(7 with the proxy's denial line naming both identities, 19 plain-text resets under `STRICT` to the
zone's real workloads), the xDS port recorded as declared.

## Zone B

One failed check: "row train-writer-to-openbao: the umbrella rendered no NetworkPolicy pair". The zone
runs the TRAIN writer (`ztd-train-writer`, release `train-writer`) and holds the row's pair
(`allow-train-writer-to-openbao-egress` / `-ingress`) and its `AuthorizationPolicy`; the release `ztd`
was installed with `trainWriter.namespace: ztd-train-writer`. This commit's
`deployment/helm/ztd/zones/zone-b.yaml` does not set `trainWriter.namespace`, so the umbrella rendered
from it has no such lane. The zone file in the repository does not describe the live zone on this point.

Every matrix line held: 6 legitimate callers served over mutual TLS and counted to the destination's
SPIFFE ID, 4 impostors refused 403 with a denial line naming both identities, 24 network-layer refusals
each with Hubble's drop line, 6 mesh-layer refusals behind probe-scoped openings (3 with the proxy's
denial line, 3 plain-text resets under `STRICT`),
each with the same attempt dropped by the network and logged by Hubble. Destinations are real for the
TCR and OpenBao rows; the other management destinations and the data plane's (`ztd-data/data-target`)
are the verifier's stand-ins, as on 24 Nov (zone B's workloads run in `ztd-m3-b`, plane `m3`).

## ZT-49

The decider is `internal/bdd/microsegmentation_rows_test.go` (`readPlaneRecord`, `authorized`,
`blockedAndLogged`). A record holds when its run is on a clean tree and a final trust domain, no check
of the run failed, its matrix is held in both directions (`decidePlaneMatrix`, as ZT-55), and:

- **permitted traffic inspected and authorized**: every legitimate caller `pass`, 200, its proxy's count
  to the destination's SPIFFE ID; every probed impostor refused 403 at the mesh with `rbac_access_denied`
  and both SPIFFE IDs;
- **unauthorized lateral movement blocked and logged**: every network-layer refusal a `denied(…)` with
  Hubble's `Policy denied DROPPED` line; every mesh-layer refusal with the proxy's denial line or, without
  an identity, the reset under `STRICT`; and the same attempt (row, namespace, destination, port) dropped
  by the network with Hubble's line. At least one unlabelled caller, one management -> data drop and one
  mesh refusal.

**Neither record holds, so ZT-49 stays `@pending`.** Zone A is refused for its failed checks and probes;
zone B for its one failed check. `TestMicroSegmentationRecordDecider` holds that, accepts a copy of zone
B's record with that one check read as passed (its traffic facts all hold), and refuses that copy with
any one fact taken out (dirty tree, interim trust domain, a network refusal served, a legitimate caller
not counted, the impostor's denial line, a Hubble drop, a `STRICT` reset, the management -> data lines).

Closing the row needs one more run that passes every check, which means a further lift of the capture
validation on that zone:

- zone B, after `zone-b.yaml` declares the TRAIN writer's namespace as the live release has it
  (`trainWriter.namespace` and its `planes.extra` entry); or
- zone A, with room for the verifier's callers on the node it picks (or a verifier that spreads its
  callers over the nodes).

## Limits

- The trust zones of the row are read as the plane namespaces of one cluster (`ztd.facis.io/plane`),
  not as the two participant zones: no cross-cluster east-west traffic is probed.
- On zone B most destinations are stand-ins.
- The plain-text resets are not paired here with the proxy's `filter_chain_not_found` line (the
  verifier does not read it; the 24 Nov record paired them with a follower). The decider takes the
  network-layer drop of the same attempt, with Hubble's line, as its log.
