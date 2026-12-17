# The gateway's measurement in TRAIN before the gateway, on an install and on an upgrade

Run of 2026-12-17, 13:23:21 to 14:14:03 UTC, on a macOS arm64 workstation, on one kind cluster
(`kindest/node:v1.35.8`, one control-plane and one worker, Cilium) installed as a participant zone with the enrolment
server and the attester. The charts, the installer and the images are those of commit `4032577a3c30cec1a6b2f1aade6c382f794acdba`, with a
clean tree.

```bash
scripts/verify-atls-gateway/verify.sh --kind --publication --out <dir>
```

## What ZT-35 asks, and which half this is

An attested endpoint may serve only when its measurement is in TRAIN, and its peer must find it there.

- **Before the deployment**, this record: the run that installs or upgrades the gateway, which runs both
  roles (ingress and egress), changes nothing until the version's measurement is proven in TRAIN.
- **At the connection**, the [two-zone run of 8 December](../atls-gateway-kind-2026-12-08/README.md): each
  gateway resolves its peer's measurement from TRAIN, and zone B's gateway, in both roles, refuses zone
  A's when it is missing or differs.

The row is decided from the two records together, and fails naming the one that is not given:

```bash
BDD_MODE=cluster BDD_TARGET=kind-records BDD_RUN_ID=<run> \
  BDD_ATLS_PUBLICATION_RECORD="$PWD/docs/evidences/atls-train-publication-kind-2026-12-17" \
  BDD_ATLS_GATEWAY_RECORD="$PWD/docs/evidences/atls-gateway-kind-2026-12-08" \
  go test -count=1 ./internal/bdd -run TestFeatures -godog.tags='@ZT-35'
```

## How the run decides

Every attempt is the same command of the zone installer, for three releases in one run: the enrolment
server, the attester with the version's new attestation material, and the gateway. What changes between two
attempts is the measurement record it is given, or what TRAIN answers. Before and after each one the script
reads the release's revision, the pods of both roles, the attester's pods and the versions of its material
on the cluster.

The attester is part of it because a running one reads its measurement log on every report: new material
alone already changes what the gateway in service presents.

- A **refusal** counts only when it gives the reason the case is about and leaves the revision, every pod,
  by its UID, and the attester's material as they were.
- A **deployment** counts only when the publisher proved the measurement, the revision went up by one, the
  attester is on the new material, and both roles run on new, ready pods of the version's image that
  started on evidence they verified.

That the proof comes first is what the refusals show: the same command, without the proof, changes
nothing. [order.txt](order.txt) shows it for the four deployments too: the lines of the installer's output
in which the publisher proves the measurement and each release starts, in the order they were printed. The
second proof of each is the gateway step's own, printed when the step ends. The script does not check that
order; the file was taken from the run's output afterwards.

Two versions are deployed, with different image digests and different attested configurations, the first
installed and the second as its upgrade. The measurement is of the configuration and the root file system,
so it is the configuration that makes the two measurements differ. All of it runs twice, once for
each form the lifecycle step has: the deployment publishes its own measurement (`LIFECYCLE_PUBLISH_RECORD`), or the framework's
one writer publishes and the deployment proves it, with no token of its own (`LIFECYCLE_VERIFY_RECORD`).

## Result

All 46 checks passed ([verdict.txt](verdict.txt)). One line per attempt, with the revision, the pods,
the material and the publisher's evidence, is in [publication.jsonl](publication.jsonl).

| Case | What is wrong | Both forms, install and upgrade |
|---|---|---|
| `no-record` | no measurement record is given | refused before TRAIN is asked |
| `record-of-another-image` | this version's measurement, the other version's image | refused before TRAIN is asked: not the image the release runs |
| `record-of-another-configuration` | this version's image, the other version's measurement | refused before TRAIN is asked: not the material the same run delivers |
| `train-unreachable` | TRAIN does not answer | refused, `transport-failure` |
| `write-refused` (the deployment publishes) | TRAIN answers the write with 403 | refused, `write-rejected` |
| `write-ignored` (the deployment publishes) | TRAIN answers 200 and stores nothing | refused, `write-unconfirmed` |
| `not-published-yet` (another writer publishes) | the writer has not published this version | refused, `not-published` |
| `read-diverges` | the write is stored, and readers are still given the list from before | refused, `not-published` |
| `confirmed` | nothing | deployed: both roles on new, ready pods |

In `write-refused` and `write-ignored` the publisher's `after` is what it meant the list to hold, not what
the list holds: that is read after the refusals, and is what it was before them.

After `read-diverges` the run reads the list both ways: what readers were given, without the
measurement, and what the list holds, with it. The refusal is therefore for the reading and not for a
write that never happened. `confirmed` is the next attempt, the same command with TRAIN's answer the
only difference. After each deployment the entry holds the running version's measurement alone.

## Not shown here

- **The real TSPA.** TRAIN is the publisher's stand-in (`scripts/train-publish/fake_tspa.py`), which can
  refuse a write, drop one and answer stale reads on request. The real service's write path is in
  [TRAIN trust-list publishing](../../tspa-publish-api.md).
- **A zone.** Nothing was installed on one. There the framework has one writer, so the form that applies
  is `LIFECYCLE_VERIFY_RECORD`.
- **The running container's measurement.** The published value is the one the gateway's evidence reports;
  no part of this run measures the container as it runs
  ([attestation inputs](https://github.com/eclipse-xfsc/facis-zero-trust-demonstrator/blob/main/deployment/attestation/README.md)).
- **TRAIN lost in the middle of a run.** It is kept down for the whole attempt here. Where it answers before
  the first release and not at the gateway's step, the gateway is refused and the attester already has its
  new material ([what the gate does not cover](../../train-publish.md#the-gate-in-the-lifecycle-step)).
- **A channel.** One zone, no peer: the connection is the other half.
- **Somebody who does not use the lifecycle step.** The step is what refuses. Whoever may write to the
  namespace can install the chart without it.

## Files

| File | What |
|---|---|
| `verdict.txt`, `environment.json` | the checks, and the commit, the times, the node image and the tools |
| `publication.jsonl` | one line per attempt: the form, the stage, the case, the exit status, the message, the publisher's evidence, the release's revision, the pods, the attester and its material before and after. The run's temporary directory is written `<work>`; the rest is as the run wrote it |
| `record-1.json`, `record-2.json` | the measurement records of the two versions |
| `order.txt` | from the installer's output of the four deployments: the publisher's proofs and the start and end of each release, with their line numbers |
