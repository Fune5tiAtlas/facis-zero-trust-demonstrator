# ZT-80 Zero Trust Configuration: local run, 17–18 December 2026

STATUS

| | |
| --- | --- |
| Requirement | The Zero Trust setup can be configured, including protected resources, participant backends, mock replacement, attestation procedures and DNS records |
| Branch | `claude/zt80-2026-12-17` on the team fork, code at `CODE_SHA` (base `merge/candidate-9dec` `10ce241d`, with the ZT-45 publisher branch merged in) |
| Config branch | `config/zt80-local` on `Fune5tiAtlas/facis-zero-trust-demonstrator`, created at `10ce241d` plus `91e8ce83` (declares the five baselines); one PR head per change, `config/zt80/<change_id>` |
| Run | RUN_TIMES |
| Services | host processes on 127.0.0.1 built from this tree, plus one CoreDNS 1.12.1 container (Docker context `desktop-linux`) |
| Approvers | only `lfortes-dev`, `rgomes-ui`, `blopes-atals` count (`APPROVERS`); the PR author is the publisher account `Fune5tiAtlas` |

## What runs

`scripts/governed-config/local-up.sh` starts the disposable services that consume the five classes
(`scripts/governed-config/local.cjs`):

| Class (kind / target) | Change → revert | Deployed by the reconciler as | Read back from |
| --- | --- | --- | --- |
| Protected resource (`protected-resource` / `sample-report`) | `resource-a` → `resource-b` → `resource-a` | both participant backends restarted with that Resource's URL | the IF-01 event source of the Resource that served a journey run, and its report |
| Participant backend (`participant-backend` / `journey`) | `participant-a` → `participant-b` → `participant-a` | the journey entry restarted with that backend | the IF-01 event source of the participant on a successful journey run, with a Resource on the same run |
| Mock replacement (`mock-replacement` / `protected-resource`) | `mock` → `real` → `mock` | Resource A restarted with the `sample` adapter or the `cloud-api` adapter (interface check at start) | Resource A's request log on a journey run (`sample` / `cloud-api`) and the report (`FACIS-SAMPLE-REPORT-001` / `CLOUD-PULL-REQUESTS`) |
| Attestation procedure (`attestation-procedure` / `zone-a-zone-b`) | `mutual` → `server-side` → `mutual` | the zone A peer (`atls-probe server`, own `cmcd`) restarted in that mode; the zone B peer dials in it | each end's verdict on the other for a fresh attested channel, paired by channel binding |
| DNS record (`dns-record` / `zone-a-trust-list`) | `https://trust-a.zt80.test/lists/zone-a.json` → `https://trust-b.zt80.test/lists/zone-a.json` → back | the zone file of the authoritative CoreDNS for `zt80.test` rewritten with a new serial | `_scheme._trust.zone-a.zt80.test URI` from a caching resolver, counted only when equal to the authoritative (`aa`) answer, so after the 10 s TTL |

`scripts/governed-config/ui-host.mjs` serves the operator UI (`ui/demonstrator/src`) behind the
identity flow's own `UIAuth` boundary (`flows/demonstrator/identity-on-start.js`): signed session,
CSRF token, role from the signed realm roles, the embedded IF-06 workflow, the publisher adapter
(`flows/demonstrator/governed-publisher.cjs`) and the durable journal. The UI offers the five classes
(`ui/`). `scripts/governed-config/local-proof.sh` sends every command to that boundary as the browser
does. The reconciler (`scripts/governed-config/reconcile.mjs`, `CONSUMER=./local.cjs`) merges a PR only
after a listed approver approved its head, deploys it, and writes the receipt; the workflow reports
`verified` / `rolled-back` only on a matching read-back.

```sh
LOCAL_RUN=<dir> scripts/governed-config/local-up.sh
GITHUB_TOKEN=<fork writer> APPROVERS=lfortes-dev,rgomes-ui,blopes-atals LOCAL_RUN=<dir> JOURNAL=<dir>/governed.json \
  node scripts/governed-config/ui-host.mjs &
GITHUB_TOKEN=<fork writer> APPROVERS=lfortes-dev,rgomes-ui,blopes-atals LOCAL_RUN=<dir> \
  scripts/governed-config/local-proof.sh --out <dir>
```

## Observed

RESULTS

## Files

| File | Content |
| --- | --- |
| `verdict.txt` | every check, PASS or FAIL |
| `commands.jsonl` | every IF-06 command as sent to the boundary and its answer |
| `change-to-PR.tsv` | change ID, PR, progress and receipt revision per step |
| `approvals.jsonl` | per PR, the effective approvers under the reconciler's rule |
| `reconciler.jsonl` | the reconciler's merges, deployments and receipts |
| `journey-before-after-revert.tsv` | the observed value of each class at baseline, in review, after the change and after the revert |
| `observations.jsonl` | the raw read-backs: IF-01 events, request logs, attested-channel verdicts, DNS answers |
| `ui/` | browser captures of the operator and observer UI against the boundary host |

## Limits

- Local services only, no cluster, mesh or zone deployment. The Resource, participant backends,
  attestation peers (`atls-probe` with CMC `cmcd` v0.9.15, software attestation) and DNS are the
  repository's own components; the journey entry (`journey.mjs`) stands in for the ORCE journey step.
- The identity provider is a local fixture: sessions are signed locally as `zt80-operator` and
  `zt80-observer`; there is no Keycloak login, and the host supplies the session cookie and Origin.
  Everything after that (signature, role, CSRF, workflow) is the shipped code.
- The requester `zt80-operator` was operated by the agent running the proof; the approvals are
  GitHub reviews by team members. The publisher does not bind the UI requester to a GitHub identity.
- Mock replacement: no read-only GitHub token file was available, so the `cloud-api` adapter called
  the documented local stand-in (`cloud-stand-in.mjs`, HTTPS with a local CA, GitHub's list shape);
  `observations.jsonl` records that the stand-in answered. With `CLOUD_TOKEN_FILE` set the same run
  calls `api.github.com`. A real participant backend is refused (`CFG-REAL-API-UNAVAILABLE`).
- Inherited from the ZT-45 reconciler: it selects PRs by base and prefix without binding them to the
  journal, deploys only the newest merge (the workflow allows one change at a time), and a deployment a
  service refuses leaves a merged change without a receipt.
- The scenario hooks are reduced to the publication lock (no scenario runtime locally).
- PRs #10 and #11 were opened by two earlier starts of this proof and closed unreviewed after review
  findings; they were never merged or deployed.
