# The Connector's zone gateway inside the attested channel, on kind

Run of 2026-12-01, 19:34 to 19:50 UTC, on a workstation: two kind clusters (`kindest/node` v1.35.8,
one control-plane and one worker each, Cilium 1.20.2 with `cni.exclusive=false`), set up by
`scripts/verify-connector-channel/kind.sh` on top of the two zones of `scripts/verify-atls-gateway/`
(participant zones through `scripts/install-zone`: umbrella, SPIRE, Istio sidecar mode, zone-policy,
`ztd-openbao`, `otel-node`, `otel-gateway`, `ztd-cmcd` and `ztd-atls-gateway`); CMC v0.9.15, Envoy v1.36.10, Helm 4.3.0, kind v0.33.0; images built
from the working tree for `linux/amd64`, the platform of these nodes. Commit `eca32903` (tree clean):
the composition's charts and this proof, with the fixes the earlier runs and the review found, the
corrections agreed with the attested gateway's owner on 1 Dec, the security review's refusals and CI
check, the attested ingress's `ingress.perNode` and its refusals, rebased onto the attested gateway's
branch with main's M3 close-out (see Findings). Sixteen minutes from two empty
clusters to the verdict, under four of them the composition's own checks; the two-zone proof of the
attested gateway, whose own seventeen checks passed first in the same run, took the rest.

Reproduce:

```
ZTD_EVIDENCE_DIR=<an empty directory outside the repository> scripts/verify-connector-channel/kind.sh
```

## What the run set up

| Zone | Namespace | Releases and fixtures |
|---|---|---|
| A | `ztd-data` | the attested gateway reduced to its egress, admitting the two zone gateways; `ztd-connector-gateway` and `ztd-unlisted-gateway` (`deployment/helm/connector-gateway`, channel mode, `peer.serverName` the entry's name, a client certificate each under the same CA); the caller |
| B | `ztd-m3-b` | the attested gateway moved there, ingress only, `ingress.upstream` the entry on 8443 (`protocol: tls`); `ztd-edge` (`ingress.behindChannel`, `ingress.peerAllowList` on, `ClusterIP`); the stand-in Participant |
| B | `ztd-train` | Keycloak's test realm, the TSPA image built from the working tree, the issuer's DID document over HTTPS under a CA of the run; the trust list published there names one counter-connector, `did:web:connector-a.facis-ztd.local` (the certificate of `ztd-connector-gateway`), not `did:web:connector-x.facis-ztd.local` (`ztd-unlisted-gateway`) |

## Result

| Check | Result |
|---|---|
| `request-through-channel`: zone A's caller → `ztd-connector-gateway` → attested egress → channel → attested ingress → `ztd-edge` → Participant | PASS: 200, body `through-channel-3b6a31995967` echoed |
| `records-per-hop` | PASS: the zone gateway recorded `peer` `ztd-edge.ztd-m3-b.svc.cluster.local`, role `egress:zone-b`, `upstream` the address of the attested egress Service on 8080 (the check compares it with that Service's address); both attested gateways recorded one channel, `mutual_attestation`, TLS 1.3 (772), binding `5f3a57683c65b185…` at both ends; the allow list recorded `allowed` for `did:web:connector-a.facis-ztd.local`; the entry recorded the request, 200, `upstream` the Participant's Service (`records-through-channel.jsonl`, one line per hop) |
| `allow-list-refuses` | PASS: through `ztd-unlisted-gateway`, 403 `CHAN-ZONE-UNKNOWN` (`{"error":"peer_not_listed"}`); the allow list recorded `denied` for `did:web:connector-x.facis-ztd.local`, the entry a 403 with flag `UAEX` and no upstream (`records-allow-list.jsonl`) |
| `entry-not-reachable` | PASS: `ztd-edge` is `ClusterIP` with no node port, the one exposed Service of `ztd-m3-b` is `ztd-atls-gateway-ingress`; a probe pod of `ztd-m3-b` with its mesh proxy running (`istio-proxy`), a lane to the entry at both ends and the client certificate of `ztd-connector-gateway` (which the entry accepts through the channel) got no answer (the connection reset in the TLS handshake, status `000`), and the entry recorded no request from it |
| `no-lane-out` | PASS: no policy of the zone gateways names an address or selects their accounts; a pod with the account and labels of `ztd-connector-gateway` got no answer from zone B's attested ingress (status `000`), which recorded no new handshake |
| `channel-recovers` | PASS: the attested egress pod replaced, the next request was answered 200, body `after-cut-125d71608a54`, without a caller error, over a new channel: binding `92769603dfb8e629…`, other than the first, `mutual_attestation` at both attested gateways (`records-channel-recovers.jsonl`) |

`verdict.txt`: `verdict: all checks passed`, six checks.

**Control of `entry-not-reachable`, by hand on the zones of the run of 2026-11-30 at `73e5138a`** (the
check is unchanged since). The same probe (same
pod, lane and certificate) at the entry: refused with the entry's mesh rule as rendered (only the
attested ingress's identity), answered **200** with that rule widened to the namespace `ztd-m3-b` (and
recorded by the entry), refused again with the rule restored. The refusal the check sees is the mesh's
rule for the entry, not the entry's own TLS.

The records here: `verdict.txt`, `environment.json` (commit, dirty flag, versions, image digests),
`calls.txt` (each call's status and body), `records-through-channel.jsonl`, `records-allow-list.jsonl`
and `records-channel-recovers.jsonl` (the hops of the decisive requests), `records-<release>.jsonl`
(every access record of the two zone gateways and the entry, read after the last request's records
were written), `decisions-a-egress.jsonl` (zone A's attested egress pod at the end of the run, the one
that replaced the first), `decisions-b-ingress.jsonl` (zone B's attested ingress: the first channel,
the one `ztd-unlisted-gateway`'s request opened, and the new one) and `decisions-allow-list.jsonl`. The
first egress pod's decisions went with the pod; its side of the first channel is in
`records-through-channel.jsonl`. Cluster addresses are written as the Service they belong to
(`<ztd-atls-gateway-egress>`, `<ztd-participant>`). The installer logs, the zone files and release
values of the run and the two-zone proof's own run directory stay in the run directory.

## Findings

The first runs of the composition on this workstation found three defects, each fixed in its own
commit:

- `27f37b81`: zone A's attested gateway is upgraded in place on the kept zones, and the two-zone
  proof's tamper step had patched (and restored) its attestation ConfigMap with `kubectl patch`,
  which then owned the data: Helm's server-side apply refused the upgrade with a field conflict.
  `kind.sh` removes the ConfigMap before the upgrade, and the release recreates it.
- `1a551e1a`: in the channel mode the zone gateway's one retry was rendered on the Envoy route, which
  has no such field; Envoy refused the configuration and the zone gateway never started. The retry
  policy is now the route action's. Only the chart's channel render changed; the other CI renders
  are byte-identical.
- `46397f47`: `verify.sh` read the hops' access records after a fixed three seconds, while Envoy
  flushes its access log on an interval; the entry's record could be missing when read. The proof
  now waits up to thirty seconds for each record.

The review of the first record (run at `46397f47`) made three checks stricter and the records
complete, in `e03f1ef6` and `73e5138a`:

- `entry-not-reachable` probed the entry without a client certificate, so the entry's own TLS refused
  it whatever the mesh said. The probe now presents a certificate the entry accepts, has a lane at
  both ends (the namespace denies by default) and must run its mesh proxy; the control above shows
  that only the mesh's rule refuses it.
- `channel-recovers` asserted only the answer; it now asserts a new channel, recorded at both ends.
- `records-per-hop` compares the zone gateway's `upstream` with the attested egress Service's address.
- The per-release records are read after the last request's records are written, and cluster
  addresses are written as their Service.

This run, at `754279e3`, carries the two corrections agreed with the attested gateway's owner on
1 Dec after his tests with Envoy 1.36.10 and the real gateways: the zone gateway's one retry is
`connect-failure,reset-before-request` instead of `connect-failure,reset` (a channel cut with a `POST`
in flight had the entry receive it twice), and the `peer` cluster closes its connections after
`egress.peer.maxConnectionDuration`, 14 minutes in the channel mode (`840s` in the rendered
configuration). The six checks passed as before; it found no defect.

This run, at `d0b00839`, adds the security review's changes: the attested ingress's chart refuses a
source range wider than /16 and an address that is not IPv4, renders `ingress.sourceRanges` as a
LoadBalancer Service's `loadBalancerSourceRanges`, and the zone gateway's chart bounds the connection
duration's digits; `scripts/ci/check-channel-route.sh` guards the retry and the duration in CI. The
releases this proof installs render byte-identically (NodePort, `externalTrafficPolicy: Local`, kind's
/16 network as `sourceRanges`); the six checks passed as before.

This run, at `1bd226bf`, adds `ingress.perNode` to the attested gateway's chart: with it set, the ingress
runs as a DaemonSet, one pod on every node, for zone B's `externalTrafficPolicy: Local` (the choice of
the attested gateway's owner on 1 Dec). It is off by default, and the releases this proof installs
render byte-identically (one Deployment per role); the six checks passed as before.

This run, at `eca32903`, is the branch rebased onto the attested gateway's branch with main's M3
close-out (the mesh default deny, the L7 owner and address checks, OpenBao as its own release); the
commits above are named by their rebased hashes. It adds the chart's refusals of `ingress.perNode` with
a non-empty `nodeSelector` and of a `perNode` that is not a boolean, which leave the chart's default and
every CI render byte-identical. The attested gateway's seventeen checks and the six checks here passed as
before.

## Limits

- B → A and an entry for zone A are not part of the composition.
- Two zones on one workstation, over kind's Docker network: the peer is zone B's worker address and
  the attested ingress's node port; on the zones the peer is the zone's load-balancer address and the
  interconnect is the CUG.
- The zones' evidence is the two-zone proof's: mock evidence (CMC's software driver over a
  measurement log rendered from Git).
- The trust list is the run's own, published by the TSPA image and signed by a key of the run, not
  zone B's; the entry's server name is its cluster-local name, a zone fact on the zones.
- Kind's `ztd-m3-b` sets no `mesh.namespaceProxyImages`: the pods there take the default proxy image,
  so the coupling to zone B's own proxy runtime for that namespace is not tested here.
- The zone gateway's one retry (on a connect failure or a reset before the request was sent) is
  configured, not observed: its access record does not count attempts, and the check sends the request
  after the cut once the new egress pod has started. That a request in flight at a cut is not repeated
  is the owner's test, not this run's.
- The 14-minute connection duration is configured, not observed: the run lasts four minutes.
- `ingress.perNode` is not exercised: each kind zone has one worker, and the proof installs the ingress
  as the one-replica Deployment. One pod on every node and its rolling update are rendered and checked in
  CI (`ci/per-node-values.yaml`), not run here.
- The composition is not installed on the zones: that is the rollout's.
- The images were built for `linux/amd64`, as the release pipeline builds them.
