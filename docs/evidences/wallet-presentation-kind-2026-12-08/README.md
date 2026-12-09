# A verified presentation behind the token path, on kind

Run of 2026-12-08 on a workstation with 7.75 GiB for Docker (Docker 28.5.1, linux/arm64,
[`environment.json`](environment.json)), from 21:38:55 to 22:33:19 UTC (3265 s):
`scripts/verify-wallet-presentation/verify.sh`, from the working tree this record was taken with
(commit `47d9423a` plus the uncommitted transit holder, `sdjwt-fixture issue`, the verification
service's Kubernetes auth and its chart checks, and this proof), with `STEP_TIMEOUT=30m` for the
zone installer (see the end). 29 cases, all passed ([`verdict.txt`](verdict.txt),
[`cases.md`](cases.md)). Paths of the workstation in the records are written `<out>`.

One kind node with Cilium 1.20.2, laid out by the zone installer from the kind zone file with the
token path's additions and this proof's ([`values/zone-extra.yaml`](values/zone-extra.yaml), merged
into [`values/zone-additions.yaml`](values/zone-additions.yaml)): the wallet's service token, the
verification service's Kubernetes auth role and outcome key, the token store role's `read` on
`ocm/zone-a/keys/wallet-zone-a` and `update` on `ocm/zone-a/sign/wallet-zone-a`. The verifier's
mesh rule to OpenBao is its chart's own. SPIRE, Istio in sidecar mode, mutual TLS STRICT, the mesh
default deny, OpenBao as the `ztd-openbao` release pins it. The slice is installed by
`scripts/install-token-path/install.sh`, then, in `ztd-mgmt`, a status-list server, a PostgreSQL
for the verifier, the verification service and the wallet's key (below). Images of the slice, the
verifier and the status-list server are built from the working tree; the verifier's and the
status-list server's digests are in [`environment.json`](environment.json), the slice's in
[`slice-environment.json`](slice-environment.json) (from `install-token-path`'s `environment.json`,
the releases' update times left out).

**The wallet lane.** The proof first installs the whole OCM wallet lane (`ocm-backbone`,
`ocm-wallet`) and, when it does not come up beside the rest, removes it and creates the wallet's key
with the wallet chart's own key Job alone. In this run the lane did not come up: the wallet's
storage service restarted 6 times (`Error`) and was not available when `ocm-wallet`'s 10-minute
limit ran out ([`install-ocm-wallet.log`](install-ocm-wallet.log),
[`wallet-lane-pods.txt`](wallet-lane-pods.txt)); no pod was Pending or OOMKilled. Its own log was
not kept, so the cause is not shown here. So the key is the one the wallet chart creates, in the
wallet's engine, but the wallet's edge did not run and its published JWKS was not read (case 4d,
which run 6 below showed).

## What it shows

Each case's sentence in [`cases.md`](cases.md) says what was read; this table is their summary.

| Group | Shown |
|---|---|
| 1 zone | The token path proof's group 1 ([`zone-cases.md`](zone-cases.md)): the eight releases, OpenBao bootstrapped with Kubernetes auth, the root token revoked, and the one service token the zone file names (the wallet's). The bootstrap's log ([`zone-openbao-bootstrap.log`](zone-openbao-bootstrap.log)) names the role `verification-service`, the key `verification-service-outcome` and the wallet's token. |
| 2 slice | `install-token-path install` on the values that run wrote: the five releases and the guard deployed, the store's route on fixture outcomes, no request made. |
| 3 verifier | The status-list server (its mesh rule admits the verifier alone), the verifier's PostgreSQL (the same), and the verification service ready with Kubernetes auth: its start log ([`verification-service-start.log`](verification-service-start.log)) says the trust set loaded one issuer, and its serving record names its issuer and the key `verification-service-outcome-v1`, which it writes only after logging in and reading the key; its pod template has a token projected for the audience `openbao` and one Secret, the database URL. Over every Secret of `ztd-mgmt` the only token keys are OpenBao's own verify token and the wallet's. `trust-set` prints the outcome key ([`trust-set.json`](trust-set.json)). |
| 4 wallet | The wallet chart's key Job, under the wallet's service token, created `ocm/zone-a/keys/wallet-zone-a`. Read with the token store's own role: `ecdsa-p256`, not exportable, no plaintext backup ([`wallet-key.json`](wallet-key.json)); the same role is refused rotate, config, export of either half and create, 403 each ([`wallet-key-read.txt`](wallet-key-read.txt)). The credential issued by the fixture issuer has a `cnf` whose thumbprint is that key's; a second one is bound to a key generated in the run. The edge's JWKS (4d) is not shown in this run. |
| 5 switch | The connector's `trusted-issuers.json` gains the verifier's key beside the fixture verifier the Participant still uses ([`connector-trusted-issuers.json`](connector-trusted-issuers.json)). The store's route loses `fixture_outcomes` and presents through `verification_outcomes` with `holder.kind: transit` ([`acquisition.json`](acquisition.json)); the verifier is its one trusted outcome issuer; the pod mounts the client secret and the credential only. |
| 6 path | `install-token-path prove` on the switched slice: ZT-73 PASS, 14 cases ([`prove-cases.md`](prove-cases.md)), the Participant's call answered 200 with the resource's data and the resource's record naming the store's route client. Behind it: the store's log holds one acquisition under outcome `d0446112-…` ([`token-store-acquisition.jsonl`](token-store-acquisition.jsonl)); the verifier's log and table hold that outcome signed `verified`, role `viewer`, for the store's SPIFFE ID and the same challenge ([`verification-service-path.jsonl`](verification-service-path.jsonl)); the connector's ledger records it consumed, issuer `https://verification.zone-a.invalid`, and the access token issued on it by the verified-presentation grant to the route client ([`connector-token-requests.jsonl`](connector-token-requests.jsonl)); the outcome names the credential bound to the wallet key. |
| 7 refusals | With the credential bound to another key on the same route, the next renewal fails and the request after it is answered 502: the store's log has `outcome source failed` with stage `holder` (the stage only: which of the holder's refusals it was is not logged), and the verifier consumed none of the 4 requests the hook opened ([`refusal-other-key-verifier.txt`](refusal-other-key-verifier.txt)), so nothing was presented to it ([`refusal-other-key-store.jsonl`](refusal-other-key-store.jsonl)); with only the credential changed back, the store presented again (7a'). With the status server answering the list in which the credential is revoked, the verifier signs `revoked` / `CRED-REVOKED` and the store refuses with `CRED-OUTCOME-NOT-VERIFIED`, cause `CRED-REVOKED`. The renewal ends at that attempt and the request is answered 502 ([`refusal-revoked-store.jsonl`](refusal-revoked-store.jsonl), [`refusal-revoked-verifier.jsonl`](refusal-revoked-verifier.jsonl)). Each restored, the request is answered 200 again. |
| 8 hops | Token store to verifier (14), verifier to status-list server (1: counted by the sidecar of the status-list pod that started last, at the second restart of group 7, and the verifier keeps a list 60 s), verifier to OpenBao (10): requests answered 2xx over mutual TLS between the two identities, counted by the receivers' sidecars since each pod started. |
| 9 records | No value of the run's private directory or of the cluster's Secrets in the three namespaces (20 values, read at the end), as a line, a part between tildes, a URL's or SQL password, a JSON member named for a secret, or the base64 of any of them; and no private key, OpenBao token or SD-JWT with disclosures, in any record. |

Memory ([`memory.txt`](memory.txt)): the node used 2.9 GiB with the slice and the verifier, 5.3 GiB
while the whole lane was tried, 3.3 GiB with the key alone and after the path. The scheduler held
95 % of the node's allocatable memory in requests while the lane was tried, 65 % after the path.
The user's other kind clusters were stopped for the run.

## What it does not show

- A credential of record: the issuer is the fixture issuer, whose key is in the source, and the
  verifier's trust list is a FIXTURE file, not TRAIN.
- The wallet's published key: the whole lane did not come up in this run, so the edge's JWKS was
  not read (4d); the key is the one the wallet chart's key Job created in the wallet's engine.
- The presentation itself: neither the store nor the verifier logs it, so no key-binding JWT is
  captured. Case 6e reads that it verified under the wallet key from three facts. The outcome names
  the credential bound to the wallet key. The verifier judged it `verified` with no detail, and its
  policy accepts only a key binding signed by the key the `cnf` names. The holder checks OpenBao's
  signature against that public key before presenting.
- The OpenBao policies as OpenBao holds them: what the store's role may do on the wallet's engine
  is read from what it is answered (4b, 4c: the key itself not exportable, and the role refused
  export and configuration); the verifier's role is shown only by working.
- The Participant's answer to a refused acquisition is its own `TOKEN_RESOURCE_INVALID` (502); the
  refusal itself is read in the store's log and the verifier's table, not in that answer.
- The network policy lists of the values files: the plane's intra-plane lane and the umbrella's
  `allowMatrix` lanes admit the calls; the mesh rules are what is exercised.
- Two zones: the connector, the verifier and the store run in one cluster, so the attested channel
  between zones is not on the path.
- Rotation of the wallet key or of the outcome key, and anything under load.

## Earlier runs

Earlier runs the same day are not recorded here. Two passed 30 cases each, ending at 17:48 and
18:12 UTC, from a local merge commit, before the script was hardened. On this commit, which carries
the integration candidate's verification-service chart:

- the first stopped in group 3: that chart renders the lane to the verifier's PostgreSQL from
  `database.podSelector` and refuses network policies without it, so the values now set it;
- the second stopped in group 3 too: the chart brings its own mesh rule to OpenBao,
  `allow-verification-service-to-openbao`, which the proof's zone values also named, so the zone
  pair is gone;
- the third ended at once, on a script edited while it ran;
- the fourth was cut off by the workstation in group 7 after 22 cases had passed;
- the fifth stopped in group 1 on a shell whose `python3` had no PyYAML;
- the sixth passed 30 cases, the whole lane among them (4d: the edge's JWKS carried the OpenBao
  key), from 19:54:56 to 20:23:54 UTC, before the last round of fixes to the code and the script
  (the secret scan widened to the cluster's Secrets, signal handling, input checks, the holder's
  checks before OpenBao);
- the seventh and the eighth stopped in group 1: the registries answered slowly that evening (a
  38 MB SPIRE image took 7.5 minutes to pull on the node), and `spire` was not ready within the
  zone installer's 10-minute step limit. This run raised that limit with `STEP_TIMEOUT=30m`, the
  installer's own setting; nothing else changed.
