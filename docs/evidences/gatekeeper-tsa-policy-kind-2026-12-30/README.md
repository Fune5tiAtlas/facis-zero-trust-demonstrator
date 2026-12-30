# Gatekeeper enforcing the policy the TSA policy service holds, and blocking without one

Run of 2026-12-30, 14:46:16 to 14:59:17 UTC, of `scripts/verify-tsa-policy/admission.sh` on a throwaway kind
cluster (one node, amd64), on commit `fa4b1e6ae14b33a327821f112fe1c12ad7630d3b`, with nothing changed in the
working tree (`dirty: false` in the record). The files are the script's output, unchanged. The one commit
between that one and this record adds a sentence to the documentation: no code the run uses.

```bash
BIN=<a linux cosign, istio-crds/ and the Gatekeeper chart> scripts/verify-tsa-policy/admission.sh --out <dir>
```

It replaces the run of 18 December, whose loader went back to the policy a record on the cluster named. This
loader takes no policy from the cluster, and blocks while it knows of none of the TSA that Gatekeeper confirmed
([TSA policy service, Gatekeeper](../../tsa-policy.md#gatekeeper)).

## What ZT-36 asks

Gatekeeper loads a Rego policy package through the XFSC TSA policy service and enforces it, and a workload
that violates the policy is denied at admission. The run uses the pinned TSA and Gatekeeper images, and policy
packages signed and published with the repository's own script to a local registry.

A **denial** counts only when it is Gatekeeper's, by this policy's constraint, under the revision in force, and,
where the TSA is asked, for exactly the violations the TSA names on the same object. A denial by the block counts
under the revision `none`. An **admission** counts only when the API server created the object. Every attempt,
with both answers, is one line of [attempts.jsonl](attempts.jsonl).

That the policy came **through the TSA** rests on four things in the record, read together: the sidecar's log of
each package it verified and activated, the loader's log of what it loaded, the policy the TSA served beside the
template on the cluster, and the API server's note of the name under which that template and the constraint were
written (`managedFields`). A client chooses that name itself, so it is no proof by itself.

## Result

All 62 checks passed ([verdict.txt](verdict.txt)).

| Stage | What was seen |
|---|---|
| before the loader is installed | a privileged pod is admitted: nothing else on the cluster refuses it |
| the loader started, and a package the TSA does not verify declared (v0, signed by another key) | the TSA holds no policy, and the loader has none of it (what it logged is that the TSA did not answer; that v0 was refused is not in the sidecar's record, only that it was never active): both webhook pods enforce its block, a compliant pod and a privileged one are refused with `ADM-NO-POLICY`, and the privileged pod in a namespace without the admission label is admitted |
| v1 loaded from the TSA | the privileged pod and Deployment, the pod on the node's network and the one with a path of the node are denied; the compliant pod is admitted, and so is one that may run as root |
| v2 declared | the pod that may run as root is now denied too, and no pod of the TSA, the loader or Gatekeeper was replaced or restarted |
| a package signed by another key (v3) | refused before the TSA; Gatekeeper stays on v2 |
| the TSA stopped | Gatekeeper goes on enforcing v2, which this loader loaded, and the loader says it is no longer current; an exclusion of every namespace, added to the constraint by hand, is taken out again |
| v5 declared, which Gatekeeper takes as a candidate; then no pod of Gatekeeper can report the template in force with it (the API server refuses those reports) | after a minute the loader does not go back to v2: it blocks. A compliant pod and one that may run as root, both of which the TSA allows on v5, and a privileged pod are refused with `ADM-NO-POLICY` |
| the loader and the TSA stopped, and a policy that refuses nothing put in the template by hand, with annotations that name v2 and the record the loader of 18 December would have gone back to | both webhook pods take it, and the privileged pod is admitted: the change does open admission |
| a loader started then, with no TSA pod | it takes nothing of that template: it blocks, says that the TSA did not answer, and loads no policy. The privileged pod and the compliant one are refused |
| the TSA started again, with v5 active | v5 is loaded and the block is gone: the pod that may run as root is admitted, the privileged one denied under v5 |
| a package the TSA accepts and Gatekeeper refuses (v4 calls `http.send`) | it stays a candidate, a template without a constraint, and the loader does not stay on v2: it blocks. So does a loader started meanwhile, and so do webhook pods started meanwhile |
| v1 declared again | v1 is in force again |
| the constraint changed by hand to `dryrun`, and then given an exclusion of every namespace | both taken back |
| the loader's account | may write its own two templates and its constraint, may read none of them, and nothing else |

## Not shown here

- **A zone.** Nothing was installed on one.
- **The mesh.** None is installed, so mTLS and the authorization policy in front of the TSA are not part of this run.
- **The client's registry and signing key.** The packages come from a registry of the run, signed with a key made
  for it and thrown away with the cluster.
- **The time before a loader runs.** Until the loader has started for the first time nothing is in force, the block
  included: the first line of the table. With the loader and the TSA both stopped, the planted policy was in force
  until a loader started.
- **The minute in which a new policy waits to be confirmed.** It is written over the one before, in the same
  template, so a Gatekeeper pod may enforce it before it has reported it. By then it is signed, active in the TSA
  and accepted as a candidate. Here v5 stayed so for that minute, and then the block replaced it.
- **A loader started with the TSA there and a changed template on the cluster.** That it writes nothing until the
  TSA has answered, and then the TSA's policy with no block on the way, is in the loader's own tests
  (`internal/gatekeeperload`).
- **A TSA that answers, but not with the policy**, and **a policy the loader cannot make a template of**: both are
  in the loader's own tests.
- **Gatekeeper's error on the policy this loader loaded.** This record has none. That the loader
  blocks then, whether the TSA names that policy or does not say which it has active, is in the loader's own
  tests.
- **A block the Kubernetes API does not take.** Here it took every one. What was in force then stays; the loader's
  own tests have the case.
- **A change by hand between two polls.** The loader writes every two seconds here (ten by default); until its next
  write a cluster administrator's change counts. That account can also remove Gatekeeper itself, or change how its
  webhook fails.
- **The annotations somebody else put on the template.** The loader writes its own and removes no other: the
  record planted by hand (`ztd.facis.io/tsa-confirmed`) is still on the template in the later files. The loader
  reads none of them, and the policy in force is its own.
- **The image signature policy.** It is another constraint, which this cluster does not have.

## Files

| File | What |
|---|---|
| `verdict.txt`, `environment.json` | the checks, and the commit, the times and the images by digest |
| `attempts.jsonl` | each workload submitted: the stage, the namespace, the API server's answer and, where it was asked, the TSA's decision on the same object |
| `bundles.txt` | the packages: v0 and v3 (signed by another key), v1, v2, v4 (with a function Gatekeeper does not allow) and v5 (the data of v1) |
| `template-no-policy.json`, `template-not-confirmed.json`, `template-without-tsa.json`, `template-refused.json` | the template in force while the loader blocked: before the first policy, after v5 was not confirmed, after the loader was started without the TSA over the planted policy, and after v4 was refused |
| `template-unconfirmed.json` | the template with v5, one change after v2 and reported by no pod |
| `template-planted.json` | the template as changed by hand, with both webhook pods' reports of it |
| `tsa-pods-gone.json` | the TSA's pods as the API server listed them right before the loader was started without it: none |
| `source-v*.json`, `template-v*.json`, `constraint-v*.json`, `constraint.json` | what the TSA served under each revision, and the template and the constraint on the cluster beside it |
| `candidate-v4.json` | the candidate Gatekeeper refused, with its error |
| `pods-v1.json`, `pods-v2.json` | the pods of the TSA, the loader and Gatekeeper before and after v2: the same |
| `loader.log`, `bundle-sidecar.log`, `loader-permissions.json` | what the loader and the sidecar said, and the rules of the loader's account |
