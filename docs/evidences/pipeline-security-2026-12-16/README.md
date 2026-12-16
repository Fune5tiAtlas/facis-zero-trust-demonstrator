# The delivery pipeline's own controls, read on 16 December 2026

Read on 2026-12-16 between 20:26 and 20:35 UTC, for ZT-56. The workflows are those of this repository at
`f473707a`; the settings, the merges and the runs were read through GitHub's public API, without
changing anything. "Upstream" is the client's repository, "the release repository" the project lead's
fork, where the release candidates have been built and signed so far.

The row stays `pending`: see [What is missing](#what-is-missing).

## What was read

| Clause of ZT-56 | Reading | Evidence |
|---|---|---|
| Every third-party action is pinned to a commit | 178 of the 179 external references in the 24 workflows name a full commit SHA. The other one is the organisation's own shared workflow, kept on `@main` ([the reason](../../ci-cd.md#action-pinning)) | [workflows.tsv](workflows.tsv) |
| A run holds only the permissions it needs | All 24 workflows declare their permissions, none of them with a write scope at the top, and none uses `write-all`. Nine jobs, in eight workflows, hold a named write scope | [workflows.tsv](workflows.tsv) |
| No secret in a log | The run that built `v0.1.0-rc.5` scanned the logs of its two jobs that hold the signing key, 550 020 bytes, for five shapes of key material: no hit. The baseline's canary, a secret printed on purpose, was masked | [log-audit.txt](log-audit.txt) |
| Artefacts are signed before use | `v0.1.0-rc.5` as published: the manifest, the repository SBOM and 28 images verify against the interim key, and a set with one byte added is refused | [record of 11 December](../release-verified-2026-12-11/README.md) |
| Every run is logged | GitHub records every run and lists them publicly: 5256 upstream and 324 in the release repository at this reading | the Actions page of each repository |
| `main` takes nothing without a review | The upstream rule has been active since 2026-11-30 14:43 UTC. `main` has received 21 commits since then: each is the merge of a pull request that someone other than its author had approved at the commit that was merged, and no author merged their own | [settings-upstream.json](settings-upstream.json), [merges.tsv](merges.tsv) |
| A merge without the review is refused | All 19 open pull requests lack the review, and GitHub reports every one as `BLOCKED` | [open-pull-requests.tsv](open-pull-requests.tsv) |

The log audit looks for known shapes. It says that none of them is in those logs, not that no secret
of any other form could be.

At `f473707a` two workflows that sign, `policy-publish.yml` and `tsa-policy.yml`, did not run that audit.
They do since `c50aad82`, and neither has been run since
([what the rehearsal found](../client-key-rehearsal-2026-12-16/README.md#what-it-found)).
The log of the one run that has published the policy package, on 15 December, was searched by hand with
the audit's own patterns: 25 706 bytes, no hit.

## The tags and the two environments

| Control | Upstream | Release repository |
|---|---|---|
| Environment `release`: the refs it admits | `main`, `candidate/*`, `fixtures/*` and tags `v*`, as [required](../../ci-cd.md#release-tags-and-the-release-environment) | the same |
| Rule on the tags `v*` | **none** | **none** |
| Environment `admission-evidence` | **does not exist** | **does not exist** |

Without a rule on the tags, every account that can write to the repository can create a tag `v*`. The
environment `release` admits such a tag, so the run it starts reaches the job that holds the signing
key. Reaching that job should be left to the release maintainers, and today it is not.

`admission-evidence.yml` names an environment that does not exist. Until an administrator creates it
with its reviewers, the job has no kubeconfig and stops with a notice. GitHub creates a missing
environment, without any protection, the first time a job names it, so it has to be created before the
workflow is first started.

## Exceptions

| Exception | Why, and what bounds it |
|---|---|
| `eclipse-xfsc/dev-ops` on `@main` | The requirements ask for the shared workflow to be referenced. It is inside the client's organisation, and it is the only reference that is not pinned |
| Administrators can bypass the environments | GitHub's setting, on in both repositories (`can_admins_bypass`). Turning it off is for an administrator |
| `fixtures/*` in the environment `release` | Needed while the admission fixtures are published; to be removed afterwards |

## What is missing

1. **The rule on the tags and the environment `admission-evidence`**, in the repository the release is
   published from. Only an administrator can create them.
2. **A refusal that only the missing review explains.** None of the 19 pull requests had all six
   required checks green at this reading, so the checks alone would also have blocked them.
3. **An unauthorised start, refused.** The
   [signing environment audit](../../ci-cd.md#signing-environment-audit) has not been run in either
   repository.
4. **Three settings that this reading could not see**, because only an administrator can: who may bypass
   the rules, the default permission of the workflow token, and whether Actions is limited to pinned
   actions.

## Reproduce

With `gh` signed in, jq and `<repository>` the repository to read:

```
bash scripts/check-workflow-hygiene.sh
gh api repos/<repository>/rulesets --jq '.[] | "\(.id) \(.name) \(.target) \(.enforcement)"'
gh api repos/<repository>/environments --jq '.environments[] | "\(.name) \(.can_admins_bypass)"'
gh api repos/<repository>/environments/release/deployment-branch-policies --jq '.branch_policies[] | "\(.type) \(.name)"'
gh api repos/<repository>/environments/admission-evidence
gh pr list -R <repository> --state open --json number,reviewDecision,mergeStateStatus
```

The fifth command answers 404 as long as the environment does not exist.
