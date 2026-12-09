# The tamper hook's worker run by hand on two kind zones

Run of 2026-12-09, 18:05 to 18:39 UTC, on a workstation (Apple silicon, macOS;
`kindest/node` v1.35.8, kind v0.33.0, Helm 4.3.2, kubectl 1.37.2, Go 1.27.0, Docker 29.10.1, bash 5.3),
from a clean checkout of commit `4503278b`. `scripts/verify-atls-gateway/train-tamper-by-hand.sh` ran
on the kept clusters of a run of the two-zone proof: 21 checks, all passed (`verdict.txt`, exit
status 0, `environment.json`).

The hook is built into the ORCE image, and the
[record of the same day](../orce-tamper-hook-kind-2026-12-09/README.md) shows it called through ORCE,
with ORCE in the cluster that also holds the trust list's write API. Where ORCE runs on another
cluster than the TSPA, the worker is run by hand: an operator starts the same
`scripts/scenario-tamper/tamper.sh` from a workstation that holds the kubeconfigs of both zones,
through `scripts/scenario-tamper/by-hand.sh`, while ORCE drives the journey
([scripts/scenario-tamper](../../../scripts/scenario-tamper/README.md#by-hand-from-a-workstation)).
This record is that path: nothing of ORCE is installed, and every write of the scenario is made from
the workstation.

| Step | What ran | Result |
|---|---|---|
| The two-zone proof, kept | `KEEP=1 scripts/verify-atls-gateway/verify.sh --kind` at commit `4503278b` (tree clean) | 49 checks passed, 18:05:06 to 18:22:15 UTC (`atls-gateway-verdict.txt`, `atls-gateway-environment.json`) |
| The run by hand on that kept run | `train-tamper-by-hand.sh` at the same commit (tree clean), its second start ([Found on the way](#found-on-the-way)) | 21 checks passed, 18:35:33 to 18:39:24 UTC |

The clusters and the registry were removed afterwards.

Reproduce:

```
KEEP=1 scripts/verify-atls-gateway/verify.sh --kind --out <dir>
scripts/verify-atls-gateway/train-tamper-by-hand.sh --out <dir>
kind delete cluster --name ztd-atls-a; kind delete cluster --name ztd-atls-b; docker rm -f kind-registry-atls
```

## What ran where

| Part | In this run | Where it differs from the participant zones |
|---|---|---|
| Worker | `tamper.sh` on the workstation (macOS, bash 5.3), started by `by-hand.sh` with zone A's and zone B's kubeconfigs, a record, a client and a state directory, and nothing else | the same |
| TSPA and resolver | the repository's stand-ins as one pod `ztd-mgmt/tcr` of zone A; the TSPA's write port is a mesh port, authorised for the writer's identity alone, which no workload of the run has | the trust framework's TSPA, in zone B. Here the forwards are pointed at zone A's cluster (`TAMPER_TSPA_KUBECONFIG`); on the zones that setting is left out |
| Path to the TSPA and the token issuer | `by-hand.sh` opens a `kubectl port-forward` to the Service each address names and tells curl to connect to it; the URLs stay the in-cluster ones | the same, to two Services of zone B |
| Token issuer | the stand-in's own token endpoint | the realm the TSPA trusts |
| Trust-list writer | in zone B: its Deployment as the chart names it, scaled to no pod (what `by-hand.sh` reads the framework and the addresses from), its Lease and checkpoint, and `scripts/train-writer/writer.py once` run from the workstation against zone B's API server | the writer's own pod |
| Public trust list | the TSPA's own read endpoint, through the forward | its public address (`TAMPER_LIST_URL`) |
| Probe | `probe-kubectl.sh` through zone A's kubeconfig: one request from zone A's caller, then the decision record zone A's egress gateway wrote for it | the zones have no caller for it ([below](#what-the-run-does-not-show)) |
| Cache window | the gateway's `ttlSeconds` is 10 and the worker waits 12 s | 300 s |
| Quiet period after taking the Lease from a live holder | 90 s | the same |

## Result

Baseline and channel. With zone B's gateway measurement published (`bd01a285e5fc…`), the A → B call
was answered 200 and zone A's egress recorded `established` through that entry with `expectedCount` 1
(`established-accepted.json`). A mesh workload's request to the TSPA's port got no answer: the
worker's way in is the forward.

The preflight (`by-hand-preflight.txt`). `by-hand.sh preflight` read the framework and the two
addresses from the writer's Deployment in zone B, its Lease (no holder yet), the record, the list
through its own forwards, zone A's gateway and caller, and the state directory, and ended
`preflight: a tamper could start`. The list, its count of writes, the Lease and the lock were the
same before and after, and no forward was left open.

Stopped by `by-hand.sh` before the worker ran (the same four things compared before and after each):

| Call | What it said | File |
|---|---|---|
| `preflight` with zone A's kubeconfig given as zone B's | no writer there; `a tamper would not start` | `by-hand-preflight-exchanged.txt` |
| `tamper`, the question answered with another word than the framework's name | `not confirmed: nothing was written`, exit 2 | `by-hand-not-confirmed.txt` |
| `tamper` without the publisher's client | `the publisher's client is not set`, exit 2 | `by-hand-no-client.txt` |
| `tamper` while this machine holds one | `this machine already holds a tamper: restore it first`, exit 2 | `by-hand-second-tamper.txt` |

An interrupt before the write (`by-hand-interrupted-before-the-write.txt`). With the writer the live
holder of the Lease, a tamper was started in a process group of its own and sent the interrupt signal,
as Ctrl-C does, two seconds after it took the Lease, inside the 90 s it waits before its first write.
It left the list as it was with no write, the Lease without a holder, no lock on the workstation and
no forward. The writer's next pass took the Lease again (`writer-retaken.jsonl`).

The tamper (`by-hand-tamper.txt`, `job-tamper.json`). The operator typed the framework's name. The
worker held the baseline to the record and to the verifier's own record of a new channel, took the
Lease from the live writer in zone B by compare-and-swap, waited 90 s, replaced the whole set through
the publisher over the forward, read the tampered value back alone, waited the cache window and read
it again. Afterwards the list held the tampered value alone after exactly one write
(`tspa-writes.jsonl`), the Lease named `scenario-tamper:tamper-1`, the lock was held on the
workstation and no forward was left. During the scenario a pass of the real writer ended with
`not-leader`, naming the scenario, and wrote nothing (`writer-during.jsonl`).

The run. The next A → B call got no answer. Zone A's egress recorded `refused`,
`CHAN-MEASUREMENT-MISMATCH`, for `spiffe://zone-b/gateway` and no channel (`refused-tampered.json`);
zone B's ingress recorded `refused` and no channel, and zone B's echo logged nothing of the call
(`refused-tampered-b-ingress.json`, `echo-b.log`).

The restore, by another operator (`by-hand-restore.txt`, `job-restore.json`). The baseline went back
through the same publisher with one write and was read back alone; after the cache window the
worker's probe opened a channel through zone A's kubeconfig, and zone A's egress recorded
`established` under it. The run's record names both operators and marks the takeover
(`hook-run-tamper-1.json`). The Lease had no holder, the lock was free, no forward was left, and the
next A → B call was answered 200 (`established-restored.json`).

An interrupt after the write (`by-hand-interrupted-after-the-write.txt`,
`by-hand-restore-after-the-interrupt.txt`). A second tamper was interrupted the same way two seconds
into its cache window. It left the tampered value published, the Lease naming the scenario and the
tamper recorded on the workstation with the status `tampered`, and no forward. A restore put the
baseline back with one write, its probe was recorded `established`, and the Lease and the lock were
free again (`hook-run-tamper-3.json`).

Last, the writer's next pass took the Lease again (`writer-after.jsonl`, `lease-after.json`), and the
record holds neither the client's secret nor a path of the workstation.

## What the run does not show

- A write to the trust framework's TSPA through a forward, with a token of its realm. The TSPA and the
  token issuer here are stand-ins.
- The participant zones. `by-hand.sh preflight`, which only reads, was run against them on
  9 December 2026: both API servers, the writer and its live Lease, the record, the TSPA and the token
  issuer through the forwards, and the public list holding the record's value alone for the gateway
  all held. Two points did not: neither zone had the attested gateway installed, and the verifying
  zone had no caller for the probe. A tamper would not start there, and `by-hand.sh` says so.
- A caller for the probe on the zones. Their zone files admit the connector gateway alone to the
  attested gateway's egress; which workload sends the probe's request there is not decided.
- The zones' times: a 300 s cache window on each side, and a Lease written for an hour. One forward
  to the zones' TSPA Service, left without traffic for 330 s, still carried a read afterwards (the
  same day, read only).
- A workstation that sleeps or loses its network in the middle of a run. The forwards are started
  again when they end; that was not exercised.
- `by-hand.sh` on Linux. The worker's own tests ran on both ([below](#found-on-the-way)).

## Found on the way

- The script's first start on this kept run stopped in its set-up, before any check (18:22 to 18:27
  UTC, exit status 125, `zone A: the stand-in pod is not ready`). The download of the stand-ins' image
  had stalled on zone A's node at one layer, and every later pull of the image waited on it, while the
  registry served that layer to a direct request from the same node in four seconds. Restarting the
  node's container runtime ended the stalled download. The half-made stand-ins were removed and the
  script was started again on the same kept run, from the same checkout; the 21 checks are that
  start's.
- A recorded process number that belongs to another process. The worker keeps the number of the
  process that tampered, and a restore waits while that process is alive. It told the worker from
  another process by `/proc`, which a macOS workstation does not have: there, any live process of the
  same user with that number blocked the restore with `409 TAMPER-SCENARIO-LOCKED` (the worker's test
  for it was skipped off Linux). The worker now asks `ps` where there is no `/proc`. With the case no
  longer skipped, the worker of the commit before the change fails it on macOS (69 passed, 1 failed);
  the changed worker passes all 70 on macOS and all 70 inside the ORCE image (`worker-tests.txt`).
- A command a script starts in the background has the interrupt signal ignored, and so has everything
  it starts. The rehearsal's interrupted runs therefore set the signal back to its default before they
  start `by-hand.sh`, as a terminal does; without that the signal reached nothing and the tamper ran
  to its end.

## Files

`verdict.txt`, `environment.json`: the 21 checks and the run's settings; `atls-gateway-verdict.txt`,
`atls-gateway-environment.json`: the kept two-zone proof. `by-hand-*.txt`: each call of `by-hand.sh`
as the operator saw it, local paths replaced. `job-tamper.json`, `job-restore.json`: the worker's
events and result. `hook-calls.jsonl`, `hook-run-tamper-1.json`, `hook-run-tamper-3.json`: the
worker's own records on the workstation. `record-b-baseline.json`: the gateway's measurement record.
`tspa-writes.jsonl`, `publish-outside-the-hook.txt`: every write the stand-in TSPA received, and the
baseline's publication. `writer-before.jsonl`, `writer-retaken.jsonl`, `writer-during.jsonl`,
`writer-after.jsonl`, `lease-after.json`: the real writer's passes and the Lease at the end.
`calls.txt`, `established-accepted.json`, `refused-tampered.json`, `refused-tampered-b-ingress.json`,
`established-restored.json`, `decisions-a-egress.jsonl`, `decisions-b-ingress.jsonl`, `echo-b.log`:
the three A → B calls and what the gateways recorded. `worker-tests.txt`: the worker's tests on
macOS and inside the ORCE image.
