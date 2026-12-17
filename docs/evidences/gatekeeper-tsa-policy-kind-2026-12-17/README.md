# Gatekeeper enforcing the policy the TSA policy service holds

Run of 2026-12-17, 20:16:28 to 20:28:28 UTC, of `scripts/verify-tsa-policy/admission.sh` on a throwaway kind
cluster (one node, arm64), on commit `83e26719cf8217c6bb6b84745313c52f3b15919d` with a clean tree. The files are the
script's output, unchanged.

```bash
BIN=<a linux cosign, istio-crds/ and the Gatekeeper chart> scripts/verify-tsa-policy/admission.sh --out <dir>
```

## What ZT-36 asks

Gatekeeper loads a Rego policy package through the XFSC TSA policy service and enforces it, and a workload
that violates the policy is denied at admission. The run uses the pinned TSA and Gatekeeper images, and policy
packages signed and published with the repository's own script to a local registry.

A **denial** counts only when it is Gatekeeper's, by this policy's constraint, under the revision in force, and
for exactly the violations the TSA names when it is asked about the same object. An **admission** counts
only when the API server created the object. Every attempt, with both answers, is one line of
[attempts.jsonl](attempts.jsonl).

That the policy came **through the TSA** rests on four things in the record, read together: the sidecar's log of each
package it verified and activated, the loader's log of what it loaded, the policy the TSA served beside the
template on the cluster, and the API server's note of the name under which that template and the constraint were
written (`managedFields`): the loader's alone. A client chooses that name itself, so it is no proof by itself.

The row is decided from this record:

```bash
BDD_MODE=cluster BDD_TARGET=kind-records BDD_RUN_ID=<run> \
  BDD_GATEKEEPER_TSA_RECORD="$PWD/docs/evidences/gatekeeper-tsa-policy-kind-2026-12-17" \
  go test -count=1 ./internal/bdd -run TestFeatures -godog.tags='@ZT-36'
```

## Result

All 48 checks passed ([verdict.txt](verdict.txt)).

| Stage | What was seen |
|---|---|
| before the policy is loaded | a privileged pod is admitted: nothing else on the cluster refuses it |
| v1 loaded from the TSA | the privileged pod and Deployment, the pod on the node's network and the one with a path of the node are denied; the compliant pod is admitted, and so is one that may run as root, which v1 allows |
| the same privileged pod in a namespace without the admission label | admitted: Gatekeeper is not asked there |
| v2 published and declared | the pod that may run as root is now denied too, and no pod of the TSA, the loader or Gatekeeper was replaced or restarted |
| a package signed by another key | refused before the TSA; Gatekeeper stays on v2 |
| the TSA stopped | Gatekeeper goes on enforcing v2, and the loader says it is no longer current; an exclusion of every namespace, added to the constraint by hand, is taken out again all the same |
| v5 declared, which Gatekeeper takes as a candidate and then does not confirm in force (the API server refuses the reports of its pods on that one change) | after a minute v2, the last confirmed, is written back and is in force: a pod v5 would admit is denied under v2; the loader is not ready until v2 is declared again |
| a package the TSA accepts and Gatekeeper refuses (it calls `http.send`) | it stays a candidate, a template without a constraint: the template in force is not written to, v2 stays in force, and the loader is not ready; the same for a loader started anew, and after both Gatekeeper webhook pods were replaced |
| v1 declared again | v1 is in force again |
| the constraint changed by hand to `dryrun`, and then given an exclusion of every namespace | both taken back |
| the loader's account | may change its own two templates and its constraint, and nothing else |

## Not shown here

- **A zone.** Nothing was installed on one.
- **The mesh.** None is installed, so mTLS and the authorization policy in front of the TSA are not part of this run.
- **The client's registry and signing key.** The packages come from a registry of the run, signed with a key made for
  it and thrown away with the cluster.
- **The minute in which a new policy waits to be confirmed.** It is written over the one before, in the same template,
  so a Gatekeeper pod may enforce it before it has reported it. By then it is signed, active in the TSA and accepted as
  a candidate.
- **A change by hand between two polls.** The loader writes every two seconds here (ten by default); until its next
  write a cluster administrator's change counts. That account can also remove Gatekeeper itself.
- **The image signature policy.** It is another constraint, which this cluster does not have
  ([admission record](../admission/kind-2026-12-17/README.md)).

## Files

| File | What |
|---|---|
| `verdict.txt`, `environment.json` | the checks, and the commit, the times and the images by digest |
| `attempts.jsonl` | each workload submitted: the stage, the namespace, the API server's answer and the TSA's decision on the same object |
| `bundles.txt` | the packages: v1, v2, v3 (signed by another key), v4 (with a function Gatekeeper does not allow) and v5 (the data of v1) |
| `template-given-back.json` | the template in force after v5 was not confirmed: v2's policy, two changes on |
| `source-v1.json`, `source-v2.json` | the policy and data the TSA had active under each revision |
| `template-v1.json`, `template-v2.json`, `constraint-v1.json`, `constraint-v2.json` | what Gatekeeper was given under each revision, who wrote it and what each Gatekeeper pod reported; v1 as it was declared the second time |
| `constraint.json` | the constraint at the end of the run |
| `candidate-v4.json` | the package Gatekeeper refused, with its error |
| `pods-v1.json`, `pods-v2.json` | the pods and their restarts before and after the change to v2 |
| `loader.log`, `bundle-sidecar.log` | what was loaded and what was refused, with the reason, of every pod the run had |
| `loader-permissions.json` | the rules of the loader's account |
