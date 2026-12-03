# ZT-53, ZT-51 and ZT-41 as executable BDD, and the small rows left pending (2026-12-03)

Three rows run as Go scenarios in the cluster mode, on a workstation (Darwin arm64, Go 1.27.0). No
cluster and no zone was created or touched. The attested-channel rows of the same day have their
own [record](../bdd-attested-channel-2026-12-03/README.md).

| Row | Steps | Target, commit, run | Result |
|---|---|---|---|
| ZT-53 Multi-Tenancy and Tenant Isolation | `internal/bdd/tenants_rows_test.go` | `kind-records`, commit `a869d485` (clean), run `tenants-20261203T215537Z` | passed |
| ZT-51 Credential Revocation, ZT-41 Protected Resource Mockup | `internal/bdd/revocation_resource_rows_test.go` | `local-services`, commit `fc2998eb` (clean), run `class-a-20261203T215852Z-2e2362`; Docker `postgres:16.10-alpine@sha256:0296606…`, `openbao/openbao:2.7.0@sha256:71156a1…` (dev mode, transit mounted), removed after the run | passed, passed |

```bash
BDD_TENANTS_RECORD=docs/evidences/tenants-kind-2026-11-22 BDD_TARGET=kind-records BDD_RUN_ID=<run> \
  BDD_MODE=cluster GODOG_CUCUMBER_OUT=bundles/bdd/tenants-cluster.json go test -count=1 ./internal/bdd -godog.tags=@ZT-53
TOKEN_STORE_TEST_DATABASE_URL=postgres://... TRANSIT_TEST_ADDR=http://127.0.0.1:<port> TRANSIT_TEST_TOKEN=... \
  BDD_TARGET=local-services BDD_RUN_ID=<run> BDD_MODE=cluster GODOG_CUCUMBER_OUT=bundles/bdd/zt41-51-cluster.json \
  go test -count=1 ./internal/bdd -godog.tags='@ZT-41,@ZT-51'
```

## Rows

| Row | Decided from | What the decision requires |
|---|---|---|
| ZT-53 | the record of `scripts/verify-tenants/verify.sh --kind`, [tenants-kind-2026-11-22](../tenants-kind-2026-11-22/README.md), named by `BDD_TENANTS_RECORD` | `verdict: PASS` and no `FAIL`; for each tenant, both ways: own data 200 with the tenant's name, own credentials and policy configuration 200, own member through own guard 200 with guard and policy events `allowed` carrying the tenant; the other tenant's data dropped by the network (Hubble `Policy denied DROPPED` between the two namespaces kept) and, behind a probe-scoped opening, 403 from the receiver's proxy with a denial line naming both namespaces' identities; the other tenant's `tenant-credentials` and `ztd-policy-config` neither read nor changed (the API server's 403 `Forbidden` for the other tenant's account kept); the other tenant's member refused by the target's guard 403 `POL-RULE-DENY` `m3-tenant-membership`, guard and policy events carrying the target tenant. `TestTenantRecordDecider` (strict) refuses a copy with any one of these taken out |
| ZT-51 | `verification-service`: `TestEachFailureIsADistinctRefusal`; `internal/presentation`: `TestJudge`; `renew`: `TestEndToEndPresentationGrantTokenProtectedCallAndRenewal`, `TestARevokedCredentialEndsRenewalAtTheStore`, `TestRenewalFailsClosedWithoutAnOutcome`; `internal/policyhook/hook`: `TestSubstitutionRefusalKeepsTheEvaluatedRule` | all passed (a skip fails the row); a revoked credential signed `revoked` / `CRED-REVOKED`, an unreadable status list `failed` / `CRED-STATUS-UNAVAILABLE`; the store refuses either outcome and zone B issues no token (the revoked credential at acquisition and at renewal, the unreadable status list at each renewal attempt); substitution then has no upstream token, and the guard denies a request it cannot substitute. `vp-e2e.txt`: `revoked credential: … revoked CRED-REVOKED -; the store refused the outcome (…CRED-OUTCOME-NOT-VERIFIED…), zone B consumed nothing`, beside the control (presentation verified, token issued, protected call 200) |
| ZT-41 | `participant`: `TestApplicationFeedEndToEnd`; `protectedresource`: `TestTokenModeScopeTable`, `TestTokenModeVerifierRefusalNeverReachesHandler` | all passed: real connector tokens per role at the Resource in token mode, `report-reader` the full report (`RESOURCE_REPORT_RETURNED`), `report-viewer` the summary (`RESOURCE_SUMMARY_RETURNED`), `report-both` the full report; the outsider's token (`other:write`) refused 403 with no `safeData`, the Resource's feed event `APP-RESOURCE-SCOPE-INSUFFICIENT`; the scope table's refusals expose no data; a token the verifier refuses never reaches the handler. The feed record is decided as for ZT-75 (`checkApplicationFeed`) |

## Limits

- ZT-53 is decided from the kind run of 22 Nov: tenant guards were not deployed on zone A
  ([tenants-zone-a-2026-11-22](../tenants-zone-a-2026-11-22/README.md), "Not done live"), so zone A's
  record is refused by the same decider. The row reruns nothing on a cluster; a cluster job reruns it
  by pointing `BDD_TENANTS_RECORD` at a fresh run's directory.
- ZT-51 and ZT-41 run on local services, not on a cluster: no mesh (the tests set the header a sidecar
  would set), the revocation through the IF-03 fixture status list of the verification service's test
  kit. The live revocation hook on zone A is not part of this.

## Left pending

| Row | Why |
|---|---|
| ZT-49 Micro-Segmentation | Its decision would read the plane-separation verifier's `matrix.csv` (impostor refused with a denial line, unlabelled caller dropped with Hubble's drop, legitimate caller served over mutual TLS). No run of it is committed: the zone runs keep it under the git-ignored `bundles/`, and the committed plane-separation records are markdown reports of 21 Nov on the interim trust domain. Closing it needs a cluster run of `scripts/verify-plane-separation/verify.sh` (kind or a zone) |
| ZT-13 Linux-based Docker Images | The Then needs the release image set deployed to the target and Running. CI checks `linux/amd64` on every image and admission refuses a non-Linux fixture, but no record shows the release images running on a target; needs a zone run |
| ZT-15 IONOS Cloud Environment | The Given names an approved visualization release, which does not exist yet (the concept approval is outside input), and the visualization stage of the IONOS guide is still planned. Checking the public host would also mean probing a client environment, which this work did not do |
| TDR-BDD-10 External dependency reachability | Nothing probes Keycloak, the TSPA and the TCR from a target deployment yet; `cluster-reachability` checks the API servers only. Needs the probes and a run from a zone |
| ZT-32, ZT-68 | see the [attested-channel record](../bdd-attested-channel-2026-12-03/README.md#left-pending) |

The cucumber reports (`bundles/bdd/tenants-cluster.json`, `bundles/bdd/zt41-51-cluster.json`) and each
row's `go test -json` logs and records (`bundles/bdd/evidence/bdd-zt-0{41,51,53}/`) are git-ignored.
