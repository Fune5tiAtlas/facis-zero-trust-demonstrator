# ZT-03 Trust Zone: the trust relationship read on both zones in one run (2026-12-09)

**The row stays `pending`.** This record shows both halves of the row's Then from two clusters in
one run, and the row's decider accepts it. It does not show the caller's side: the verifier ran on
the operator's workstation and reached each zone's resolver through a port-forward, because the only
workload the zones' policies admit to the resolver, the attested gateway, runs on neither zone yet
([Left pending](#left-pending)). Whether the row can be closed on this record, or needs the
resolution asked by a workload of each zone through the zone's policies, is not confirmed, and a row
with a point not yet confirmed stays `pending`.

Annex A row ZT-03, gate G2: GIVEN the two federation zones are deployed as separate participants in
isolated cluster contexts WHEN the configured trust relationship between them is exercised THEN each
zone resolves the other as an explicitly configured participant AND a zone outside the configured
relationship is not resolvable as a participant.

| | |
|---|---|
| Run | `20261209T124621Z-2377a39c`, 2026-12-09 12:46:21 to 12:46:44 UTC |
| Commit | `2377a39c` (clean tree) |
| What ran | `scripts/train-resolve/trust-zone-read.sh`: `scripts/train-resolve/zone-read.sh` on zone A, then on zone B, under one run identifier, each with its own kubeconfig |
| Where | each zone's own Trust Content Resolver (release `ztd-tcr` in `ztd-mgmt`, 1/1 ready, image `…/tcr@sha256:2b98fe1a…` on both), asked through the gateway's verifier (`cmd/train-resolve-probe`, `internal/trainresolve`) with the resolver's DID configuration check required, as both zone files set it |
| Changed on the zones | nothing: the run reads the resolver's Deployment, the `kube-system` namespace's UID, the server version and the mesh configuration, and opens a port-forward |
| Result | zone A 8 of 8 checks, zone B 8 of 8, and the two records come from two clusters: [`verdict.txt`](verdict.txt), [`zone-a/verdict.txt`](zone-a/verdict.txt), [`zone-b/verdict.txt`](zone-b/verdict.txt) |

```bash
ZONE_A_KUBECONFIG=<zone A's kubeconfig> ZONE_B_KUBECONFIG=<zone B's kubeconfig> \
  scripts/train-resolve/trust-zone-read.sh --out <a directory outside the repository>
go test -count=1 ./internal/bdd -run TestTrustZoneRecordDecider
```

## What the relationship is, and what is outside it

The relationship is the one the framework's trust-list file declares,
`deployment/train/trust-lists/trust.facis.cloud.json`, `zones`: zone `a` is
`zone-a.trust.facis.cloud` and zone `b` is `zone-b.trust.facis.cloud`. Each record copies that list
(`relationship.zones` of `environment.json`). The zone files name the same two identities as each
other's peer (`deployment/helm/ztd/zones/zone-a.yaml`, `peer.identity` and `peerIdentity`:
`spiffe://zone-b.trust.facis.cloud/gateway`; `zone-b.yaml`: `spiffe://zone-a.trust.facis.cloud/gateway`).

A name is inside the relationship when it is one of those two domains, and outside it otherwise. The
run asks each zone for two names outside it:

| Name | Why this one |
|---|---|
| `zone-unknown.trust.facis.cloud` | a zone under the framework's own domain that the framework does not declare |
| `zone-c.trust.example` | a zone of another domain; `.example` is a reserved top-level domain, so no one can register the name later and make the case pass or fail for another reason |

`zone-read.sh` refuses to start when the peer's identity is not in the domain declared for the peer,
or when one of the two outside names is a declared zone.

## The row, clause by clause

| Clause | Decided from | In this record |
|---|---|---|
| GIVEN the two federation zones are deployed as separate participants in isolated cluster contexts | each zone's `environment.json`: the kubectl context, the UID the cluster gave for its `kube-system` namespace (no two clusters share one), the trust domain of the cluster's own mesh configuration against the domain declared for the zone, the resolver's readiness; one run, one clean commit, the two reads within 15 minutes | zone A: context `zerotrust-a`, UID `3fbf9fda-…`, mesh trust domain `zone-a.trust.facis.cloud`; zone B: context `zerotrust-b`, UID `a39ae8ea-…`, mesh trust domain `zone-b.trust.facis.cloud`; each names the other as its peer; 11 seconds apart |
| WHEN the configured trust relationship between them is exercised | each zone's `probe.jsonl` holds an answered verification of the peer zone's name and of a name outside the relationship | 7 verifications per zone |
| THEN each zone resolves the other as an explicitly configured participant | the first verification of the case `accepted`: the name asked is the domain declared for the peer zone; accepted; from a fresh resolution, not the cache; an expected value and the peer's trust-list entry found; both zones in one trust list | zone A resolved `spiffe://zone-b.trust.facis.cloud/gateway` through the pointer `zone-b.trust.facis.cloud`: accepted, entry `4989e45c-…`; zone B resolved `spiffe://zone-a.trust.facis.cloud/gateway` through `zone-a.trust.facis.cloud`: accepted, entry `3724e47e-…`; both in `https://tspa.facis.cloud/tspa-service/tspa/v1/trust.facis.cloud/trust-list` |
| AND a zone outside the configured relationship is not resolvable as a participant | every verification whose pointer is not a declared zone domain: refused, `CHAN-ZONE-UNKNOWN`, no expected value, no entry; at least one under the framework's domain and one of another domain | on zone A and on zone B: `zone-unknown.trust.facis.cloud` and `zone-c.trust.example` refused `CHAN-ZONE-UNKNOWN`, "no trust list is anchored behind the pointer" |

A refusal with another code does not decide the second half: `CHAN-TRUST-UNREACHABLE` says TRAIN
could not be asked, not that the zone is absent from it.

## The verifications of the run

The same seven on each zone; "peer" is zone B on zone A and zone A on zone B.

| Case | Asked for | Zone A | Zone B |
|---|---|---|---|
| accepted | the peer's gateway with the measurement the repository records as published for it | accepted, fresh, 551 ms | accepted, fresh, 442 ms |
| accepted, again | the same, same verifier | accepted, from the cache | accepted, from the cache |
| mismatch | the peer's gateway with another value | refused `CHAN-MEASUREMENT-MISMATCH` | refused `CHAN-MEASUREMENT-MISMATCH` |
| no-digest | the peer's gateway without a measurement | refused `CHAN-MEASUREMENT-MISMATCH` | refused `CHAN-MEASUREMENT-MISMATCH` |
| unpublished | `…/not-published` in the peer's domain | refused `CHAN-MEASUREMENT-UNPUBLISHED` | refused `CHAN-MEASUREMENT-UNPUBLISHED` |
| unknown-zone | `spiffe://zone-unknown.trust.facis.cloud/gateway` | refused `CHAN-ZONE-UNKNOWN`, 550 ms | refused `CHAN-ZONE-UNKNOWN`, 537 ms |
| outside-framework | `spiffe://zone-c.trust.example/gateway` | refused `CHAN-ZONE-UNKNOWN`, 418 ms | refused `CHAN-ZONE-UNKNOWN`, 484 ms |

The accepted case and the two refusals of names outside the relationship ran within five seconds on
each zone, so the outside names were refused while the zone resolved its peer.

Files: per zone `environment.json`, `probe.jsonl` (every verification with its reason) and
`verdict.txt`; for the run [`run.json`](run.json) and [`verdict.txt`](verdict.txt).

## The decider and its strict test

`internal/bdd/trust_zone_rows_test.go` decides the row from the two zones' directories.
`TestTrustZoneRecordDecider` accepts this record and refuses:

- one zone's record alone, and one zone's record given twice;
- the single-zone reads of 5 and 8 December
  ([zone B](../train-read-zone-b-2026-12-05/README.md), [zone A](../train-read-zone-a-2026-12-08/README.md)):
  they name no cluster and are not one run;
- a copy of this record with one fact changed: both records from one cluster context; both from one
  cluster; a record that names no cluster; a cluster whose mesh trust domain is not the zone's; a
  resolver that is not ready; a dirty tree; two runs; two commits; reads hours apart; another
  framework; a failed check;
- the first half missing: zone A, or zone B, not resolving the other; an answer from the cache only;
  an acceptance without an entry; another name asked than the one declared for the peer; the two
  zones reading two trust lists;
- the second half missing: an undeclared zone, or a zone of another domain, resolved; an outside zone
  refused with a code that says TRAIN could not be asked; an outside zone with an entry found; no
  undeclared zone of the framework asked; no zone of another domain asked.

## Limits

- **The caller's side is not shown.** The verifier ran on the operator's workstation and reached each
  resolver through a port-forward, not from a workload of the zone over the lane
  `atls-gateway-to-tcr`. The resolution itself (DNS with DNSSEC, the DID document, the trust-list
  credential) ran in each zone, by the zone's resolver under its own egress policy.
- **Not inside a handshake.** The row is decided by the gateway's verifier outside a channel. The
  handshake with the TRAIN check is proven on kind ([TRAIN resolution](../../train-resolve.md), "What
  the proofs show").
- **No third zone exists.** Both outside names are names nothing stands behind. A third cluster with
  a gateway of its own, and a zone whose domain carries a pointer to another trust framework, were
  not tried: neither exists. Whether the resolver would refuse the second was not tested; the zone
  files give each gateway one peer identity (`peerIdentity`, `peer.identity`).
- **DNSSEC is as the resolver validates it.** The run does not query DNS itself.

## Left pending

| Row | Why |
|---|---|
| ZT-03 Trust Zone | The resolution from a workload of each zone through the zone's normal policies. On 9 December 2026 the mesh rule `allow-atls-gateway-to-tcr` admits one identity on each zone, the attested gateway's service account, and no attested gateway is installed on zone A or zone B (both zone files set `atlsGateway.install: false`; no release `ztd-atls-gateway`, no service account `atls-gateway` and no gateway pod on either cluster), so no workload can ask the resolver under those policies. Closing it needs the gateways rolled out with the `train` block of the zone files, then this run repeated and, from each gateway's log, an established handshake whose decision names the peer zone's trust-list entry (the format of `internal/bdd/testdata/attested-channel-zones`). Or the reading of this record accepted: the row's status is then the only change, the decider and the record are here |
| ZT-35, ZT-64 | not part of this work: they are decided by a handshake, not by a read |
