# Gatekeeper enforcing the policy the TSA policy service holds

Run of 2026-12-17, 18:22:56 to 18:31:25 UTC, of `scripts/verify-tsa-policy/admission.sh` on a throwaway kind
cluster (one node, arm64), on commit `4f93ddd4ffbdd06394e62287ce0d555858d7327e` with a clean tree. The files are the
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

The row is decided from this record:

```bash
BDD_MODE=cluster BDD_TARGET=kind-records BDD_RUN_ID=<run> \
  BDD_GATEKEEPER_TSA_RECORD="$PWD/docs/evidences/gatekeeper-tsa-policy-kind-2026-12-17" \
  go test -count=1 ./internal/bdd -run TestFeatures -godog.tags='@ZT-36'
```

## Result

All 35 checks passed ([verdict.txt](verdict.txt)).

| Stage | What was seen |
|---|---|
| before the policy is loaded | a privileged pod is admitted: nothing else on the cluster refuses it |
| v1 loaded from the TSA | the privileged pod and Deployment, the pod on the node's network and the one with a path of the node are denied; the compliant pod is admitted, and so is one that may run as root, which v1 allows |
| the same privileged pod in a namespace without the admission label | admitted: Gatekeeper is not asked there |
| v2 published and declared | the pod that may run as root is now denied too, and no pod of the TSA, the loader or Gatekeeper was replaced or restarted |
| a package signed by another key | refused before the TSA; Gatekeeper stays on v2 |
| the TSA stopped | Gatekeeper goes on enforcing v2, and the loader says it is no longer current |
| a package the TSA accepts and Gatekeeper refuses (it calls `http.send`) | Gatekeeper is given v2 back and enforces it, and the loader is not ready |
| v1 declared again | v1 is in force again |
| the constraint changed by hand to `dryrun` | put back to `deny` |
| the loader's account | may change its own template and constraint, and nothing else |

## Not shown here

- **A zone.** Nothing was installed on one.
- **The mesh.** None is installed, so mTLS and the authorization policy in front of the TSA are not part of this run.
- **The client's registry and signing key.** The packages come from a registry of the run, signed with a key made for
  it and thrown away with the cluster.
- **The image signature policy.** It is another constraint, which this cluster does not have
  ([admission record](../admission/kind-2026-12-17/README.md)).

## Files

| File | What |
|---|---|
| `verdict.txt`, `environment.json` | the checks, and the commit, the times and the images by digest |
| `attempts.jsonl` | each workload submitted: the stage, the namespace, the API server's answer and the TSA's decision on the same object |
| `bundles.txt` | the packages: v1, v2, v3 (signed by another key) and v4 (with a function Gatekeeper does not allow) |
| `source-v1.json`, `source-v2.json` | the policy and data the TSA had active under each revision |
| `template-v1.json`, `template-v2.json`, `constraint.json` | what Gatekeeper was given |
| `loader.log`, `bundle-sidecar.log` | what was loaded and what was refused, with the reason |
| `loader-permissions.json` | the rules of the loader's account |
