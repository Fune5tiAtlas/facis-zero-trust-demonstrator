# ZT-74 Participant backend mock: its events in the operator's browser (17 Dec 2026, kind)

Requirement: *the participant backend mock simulates a participant backend using the trusted channel
and pushes status data to the visualization.* This record shows one real Participant process (token
mode, in the mesh) whose registration, status and request events go from its container log through
the IF-01 route (node collector, central entry, forwarder, feed bridge over HTTPS) to the application
ORCE. There they are shown in a logged-in browser. Each event matches the producer's run ID, sequence,
timestamp and correlation ID. The reading of "trusted channel" is the one decided on 23 Nov for ZT-73
and ZT-74: the in-zone mesh (mutual TLS between workload identities, a DPoP-bound token through the
Connector's guard).

| | |
|---|---|
| Run | 17 Dec 2026, 15:53:37–15:55:02 UTC (16:53–16:55 CET), [`timeline.txt`](timeline.txt) |
| Branch / tested SHA | `claude/zt74-2026-12-17` @ `fb79ef7e9f00af3405bf9c119f0ab82d03c47c25`, clean tree ([`run.txt`](run.txt)) |
| Base | `merge/candidate-9dec` @ `f2b2be42` |
| Flow build | `a4bd2d0e927a6cf112f7a04e2c19396c6bddb003ecbce36e0727a9178050164c` (new; the candidate's was `b81be3b4…`), served as `X-FACIS-Flow-Build` and checked by `check-startup.mjs` with all 9 assets ([`check-startup.json`](check-startup.json), [`anonymous-session.headers`](anonymous-session.headers)) |
| Where | kind cluster `claude-zt74` (one node, Kubernetes v1.35.8, Istio 1.31.5 with istiod's CA, trust domain `cluster.local`), Docker Desktop on an arm64 workstation. Created for this row and deleted afterwards. No zone and no IONOS object was touched. |
| Participant run | `participant-b-6e0ce21c4cbe8bcd93feefd1` ([`runs.json`](runs.json)) |
| Requests | served `39e7a8b045d8754bc420ebae1e8e34f8` (200), refused `8303c077fbc9421435b044d913a29e41` (503, policy evaluator away) ([`requests.txt`](requests.txt)) |
| Result | 9 of 9 checks PASS ([`verdict.txt`](verdict.txt)); runner exit status 0 |

## What changed in the application (commit `124f92f6`)

The candidate's Security feed admits exactly the Guard and Policy run IDs. It also shows only the
latest panel per source, so a Participant run would show a single state. The change:

- `flows/demonstrator/security-feed-on-start.js` adds the optional `FACIS_IF01_PARTICIPANT_RUN_ID`
  (`participant-a|b-<24 hex>`; a malformed value disables the feed, like the pair). For that run only,
  the stream opens at `from_seq=0` after the snapshot. Replayed events fill a bounded history of 50 and
  leave the panels as the snapshot set them. Each history entry carries seq, ts, source, kind, state,
  reason and correlation ID, plus the phase (`registration`, `status`, `request`) when the producer
  wrote one of those labels. Other detail text is not shown. Guard and Policy runs are unchanged.
- `ui/demonstrator/src/index.js`/`index.css`: a "Recent events of this run" table under the panels.
- Flow exports regenerated with `node scripts/application/sync-flows.mjs --write` (`--check` clean);
  docs: `docs/application-security-feed.md`, `ui/demonstrator/INSTALL.md`, `runtime.env.example`.
- Test: `tests/demonstrator/security-feed-v2.test.cjs`, "a configured Participant run replays its
  retained events into a bounded history". `node --test tests/demonstrator/*.test.cjs`: 406 pass, 0 fail.

FACIS merge and target rollout pending.

## How it ran

1. `scripts/verify-guard-catalogue/verify.sh --participant` with `KEEP=1` (15:18–15:22 UTC). This set
   up the mesh chain: PostgreSQL, OpenBao, the Connector, the token store, the guard with its policy
   evaluator, and the Protected Resource in token mode. It installed the Participant from
   `deployment/helm/application-service` in token mode. Its 24 checks all passed
   ([`base-proof-verdict.txt`](base-proof-verdict.txt)). That run's own events went to its in-mesh
   bridge by harness post. **That bridge is not the one the browser read.**
2. `scripts/verify-participant-browser/kind.sh` on the kept cluster (this record):
   - The zone's node collector (`file_log` over `/var/log/pods`) and the central entry's zone listener
     ran as two processes of the pinned collector, with the configurations that
     `scripts/verify-if01-central-feed/stamp.sh` renders ([`collector-node.yaml`](collector-node.yaml),
     [`collector-entry.yaml`](collector-entry.yaml); `stamp.sh`'s own checks are in
     [`stamp-checks.txt`](stamp-checks.txt)). The entry's `zone-a` pipeline was renamed `zone-b`,
     because the Participant is Zone B's.
   - The feed bridge from `deployment/helm/feed-bridge` in `tls-proxy` mode
     ([`bridge-values.yaml`](bridge-values.yaml)). Its forwarder approves only the `ztd-m3` producers
     for `zone-b`. Its `/ingest` has no route: **the forwarder is the only writer**, and nothing posted
     events to this bridge.
   - Keycloak 26.7.4 on PostgreSQL with the realm rendered from `deployment/helm/facis-ztd-keycloak`
     (client `ztd-ui`, PKCE S256). The application ORCE is the image IONOS runs
     (`ecofacis/xfsc-orce:2.0.13`, digest in [`run.txt`](run.txt)) with the IONOS settings
     (`/dev` roots; [`orce-settings.js`](orce-settings.js), admin hash generated). Its user directory
     was initialized by `scripts/application/install.mjs apply --initialize --runtime-stopped`
     ([`install-apply.json`](install-apply.json)), then the image's runtime modules were added beside
     it. One nginx TLS front serves `ui.zt74.test` and `id.zt74.test` with a run-local CA.
   - The Participant was restarted (a new process and a new run ID). The ORCE was started with that
     run ID and the current Guard and Policy run IDs ([`orce-environment.json`](orce-environment.json)),
     with no scenario mode and no fixtures. Then the operator pod asked the Participant for one report,
     and for one more while the policy evaluator was scaled to zero.
   - `scripts/verify-participant-browser/capture.mjs` (Playwright 1.65.2, Chromium 159) logged in
     through Keycloak (authorization code, `code_challenge_method=S256`) as `demo-operator` and as
     `demo-observer`, opened **Security feed** and selected the Participant run
     ([`capture.txt`](capture.txt)).
   - `crosswalk.py` matched every event from producer to entry file, bridge, operator browser and
     observer browser.

```sh
KEEP=1 GUARD_CATALOGUE_KIND_CLUSTER=claude-zt74 GUARD_CATALOGUE_REGISTRY_NAME=kind-registry-claude-zt74 \
GUARD_CATALOGUE_HOST_REGISTRY=127.0.0.1:5079 scripts/verify-guard-catalogue/verify.sh --participant --out <private dir>
ZTD_EVIDENCE_DIR=<private dir>/stamp scripts/verify-if01-central-feed/stamp.sh
KUBECONFIG=<kind kubeconfig> CLUSTER=claude-zt74 REG=kind-registry-claude-zt74:5000 HOST_REG=127.0.0.1:5079 \
CHAIN=<private dir>/stamp/chain.yaml ZTD_EVIDENCE_DIR=<new dir> PRIVATE=<new 0700 dir> \
PLAYWRIGHT_MODULE=<playwright package> scripts/verify-participant-browser/kind.sh   # exit status = failed checks
```

The test users' passwords and the local CA key were generated into the private directory, never
printed, and are not in this record.

## Observed

[`browser-events.png`](browser-events.png) (operator) and
[`browser-events-observer.png`](browser-events-observer.png) (observer) show the same page: "Connected",
run `participant-b-6e0ce21c4cbe8bcd93feefd1`, snapshot 6, latest sequence 6. The `participant-b` panel
reads `unavailable` / `APP-TOKEN-RESOURCE-UNAVAILABLE`, and the history table lists:

| Seq | Phase | State | Reason | Correlation |
|---|---|---|---|---|
| 0 | registration | registering | APP-STEP-STARTED | the run ID |
| 1 | registration | registered | APP-STEP-COMPLETED | the run ID |
| 2 | status | presenting | APP-STEP-STARTED | the run ID |
| 3 | status | acquiring_token | APP-STEP-STARTED | the run ID |
| 4 | status | ready | APP-STEP-COMPLETED | the run ID |
| 5 | request | success | APP-RESOURCE-SUMMARY-RETURNED | `39e7a8b0…` (served) |
| 6 | request | unavailable | APP-TOKEN-RESOURCE-UNAVAILABLE | `8303c077…` (refused) |

[`event-ID-crosswalk.tsv`](event-ID-crosswalk.tsv) gives, for every event, the producer timestamp and
these facts: it is in the entry's `zone-b` file stamped `ztd.source=collector`, zone `zone-b`,
namespace `ztd-m3`; the bridge holds it byte-identical, as read by the ORCE pod with the bridge CA;
and both browsers show it with the same seq, timestamp, state and correlation ID.
[`producer-forwarder.jsonl`](producer-forwarder.jsonl) holds each producer line with its entry
resource and bridge copy. [`forwarder.log`](forwarder.log) is the forwarder's record for the run
window. The page rows are in [`browser-operator.json`](browser-operator.json) and
[`browser-observer.json`](browser-observer.json).

**Refusal.** [`refused-view.png`](refused-view.png) highlights the refused request's own row (state
`unavailable`, reason `APP-TOKEN-RESOURCE-UNAVAILABLE`). No success event exists under that ID at the
producer, the bridge or the browser (check 7). The resource has no record of it in the base proof's
design. [`refused-view-guard.png`](refused-view-guard.png) shows the guard's run in the same browser:
`guard-b denied`, `POL-PDP-UNAVAILABLE`, observed 15:54:35.597Z, about 4 ms before the Participant's refusal
event ([`browser-guard.json`](browser-guard.json)). [`refused.http`](refused.http) holds the 503 with
empty `safeData`.

**Trusted channel.** The Participant runs with its own SPIFFE identity in namespace `ztd-m3`, which is
STRICT ([`mesh-policies.json`](mesh-policies.json)). Its network policy opens only the Connector, the
guard and istiod ([`participant-networkpolicy.json`](participant-networkpolicy.json)). Its
configuration names the Connector and the guard ([`participant-config.json`](participant-config.json)).
Its sidecar records the peer identities of this process's calls
([`participant-hops.jsonl`](participant-hops.jsonl)): Connector 2×200 + 1×400 (the DPoP nonce round),
guard 1×200 + 1×503. The base proof records the receivers' side of the same hops as `mutual_tls`.

## Limits

- Local kind only, the in-zone mesh path (Istio's own CA, `cluster.local`), not the zones' SPIRE chain
  and not the attested inter-zone channel. OSC cutover and IONOS display remain pending.
- The node collector and the entry are the rendered pipelines in two plain pods: no zone gateway, no
  mTLS between collector and entry, and no demonstrator namespace policies in `ztd-observability`.
- The browser ran headless with certificate checks off for the run-local CA. The ORCE trusts that CA
  through `NODE_EXTRA_CA_CERTS`. Keycloak ran `start-dev` behind the nginx front.
- The application ORCE image is linux/amd64 and ran emulated on an arm64 node.
- The refusal is a dependency refusal (policy evaluator away), as in the earlier proofs. No
  unauthorised-caller case is shown here.
- The Policy run configured in the ORCE ended when the evaluator was scaled down for the refusal. Its
  view was not used.
- The application change is on this branch only: FACIS merge and target rollout pending.
