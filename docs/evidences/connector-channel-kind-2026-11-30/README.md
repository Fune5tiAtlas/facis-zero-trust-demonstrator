# The Connector's zone gateway inside the attested channel, on kind

Run of 2026-11-30, 21:29 to 21:44 UTC, on a workstation: two kind clusters (`kindest/node` v1.35.8,
one control-plane and one worker each, Cilium 1.20.2 with `cni.exclusive=false`), set up by
`scripts/verify-connector-channel/kind.sh` on top of the two zones of `scripts/verify-atls-gateway/`
(participant zones through `scripts/install-zone`: umbrella, SPIRE, Istio sidecar mode, zone-policy,
`ztd-cmcd` and `ztd-atls-gateway`); CMC v0.9.15, Envoy v1.36.10, Helm 4.3.0, kind v0.33.0; images built
from the working tree for `linux/amd64`, the platform of these nodes. Commit `b9bca287` (tree clean):
the composition's charts and this proof, with the three fixes the first runs on this workstation found
(see Findings). Fifteen minutes from two empty clusters to the verdict, nine of them the two-zone
proof of the attested gateway, whose own seventeen checks passed first in the same run.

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
| `request-through-channel`: zone A's caller → `ztd-connector-gateway` → attested egress → channel → attested ingress → `ztd-edge` → Participant | PASS: 200, body `through-channel-b619b870a3ca` echoed |
| `records-per-hop` | PASS: the zone gateway recorded `peer` `ztd-edge.ztd-m3-b.svc.cluster.local`, role `egress:zone-b`, its upstream the local attested egress on 8080; both attested gateways recorded one channel, `mutual_attestation`, TLS 1.3 (772), binding `3ff8e93f21799b28…` at both ends; the allow list recorded `allowed` for `did:web:connector-a.facis-ztd.local`; the entry recorded the request, 200 (`records-through-channel.jsonl`, one line per hop) |
| `allow-list-refuses` | PASS: through `ztd-unlisted-gateway`, 403 `CHAN-ZONE-UNKNOWN` (`{"error":"peer_not_listed"}`); the allow list recorded `denied` for `did:web:connector-x.facis-ztd.local`, the entry a 403 with flag `UAEX` and no upstream (`records-allow-list.jsonl`) |
| `entry-not-reachable` | PASS: `ztd-edge` is `ClusterIP` with no node port, the one exposed Service of `ztd-m3-b` is `ztd-atls-gateway-ingress`; a meshed probe of `ztd-m3-b` given a lane to the entry got no answer (status `000`) |
| `no-lane-out` | PASS: no policy of the zone gateways names an address or selects their accounts; a pod with the account and labels of `ztd-connector-gateway` got no answer from zone B's attested ingress (status `000`), which recorded no new handshake |
| `channel-recovers` | PASS: the attested egress pod replaced, the next request was answered 200, body `after-cut-b7fec1b46395`, without a caller error; the new pod opened a new channel (binding `8d257abe27a9f1b0…`, in both attested gateways' records) |

`verdict.txt`: `verdict: all checks passed`, six checks.

The records here: `verdict.txt`, `environment.json` (commit, dirty flag, versions, image digests),
`calls.txt` (each call's status and body), `records-through-channel.jsonl` and
`records-allow-list.jsonl` (the hops of the two decisive requests), `records-<release>.jsonl` (the
access records of the two zone gateways and the entry, read once at the end of the run),
`decisions-a-egress.jsonl` (the decisions of zone A's attested egress pod at the end of the run, the
one that replaced the first), `decisions-b-ingress.jsonl` (zone B's attested ingress, all three
channels) and `decisions-allow-list.jsonl` (the allow list's). The end-of-run reads do not wait for
Envoy's flush: the access records of the last request (`after-cut-…`) are missing from
`records-ztd-connector-gateway.jsonl` and `records-ztd-edge.jsonl`; that request is in `calls.txt`
and in the allow list's decisions (`seq` 2). The first egress pod's decisions went with the pod;
its side of the first channel is in `records-through-channel.jsonl`. The installer logs, the zone
files and release values of the run and the two-zone proof's own run directory stay in the run
directory.

## Findings

The first runs of the composition on this workstation found three defects, each fixed in its own
commit before the run recorded here:

- `e23b6133`: zone A's attested gateway is upgraded in place on the kept zones, and the two-zone
  proof's tamper step had patched (and restored) its attestation ConfigMap with `kubectl patch`,
  which then owned the data: Helm's server-side apply refused the upgrade with a field conflict.
  `kind.sh` removes the ConfigMap before the upgrade, and the release recreates it.
- `6a72e63e`: in the channel mode the zone gateway's one retry was rendered on the Envoy route, which
  has no such field; Envoy refused the configuration and the zone gateway never started. The retry
  policy is now the route action's. Only the chart's channel render changed; the other CI renders
  are byte-identical.
- `b9bca287`: `verify.sh` read the hops' access records after a fixed three seconds, while Envoy
  flushes its access log on an interval; the entry's record could be missing when read. The proof
  now waits up to thirty seconds for each record.

## Limits

- B → A and an entry for zone A are not part of the composition.
- Two zones on one workstation, over kind's Docker network: the peer is zone B's worker address and
  the attested ingress's node port; on the zones the peer is the zone's load-balancer address and the
  interconnect is the CUG.
- The zones' evidence is the two-zone proof's: mock evidence (CMC's software driver over a
  measurement log rendered from Git).
- The trust list is the run's own, published by the TSPA image and signed by a key of the run, not
  zone B's; the entry's server name is its cluster-local name, a zone fact on the zones.
- The composition is not installed on the zones: that is the rollout's.
- The images were built for `linux/amd64`, as the release pipeline builds them.
