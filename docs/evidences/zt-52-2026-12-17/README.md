# ZT-52 fail-secure: the deployed alerts and the policy engine's refusal, on kind

Run of 2026-12-17, 15:08 to 15:26 UTC (16:08 to 16:26 CET), on a macOS workstation, on one disposable
kind cluster `claude-zt52` (Docker Desktop runtime), deleted after the run.

- Branch `claude/zt52-2026-12-17`, tested commit `1bc085f396bee950932281fe860cf7868ac0ffb8`, tree clean
  (`slice/environment.json`), base `f2b2be42` (integration candidate `merge/candidate-9dec`). The commits
  after it on the branch add only this record and documentation.
- kindest/node v1.35.8, Cilium 1.20.2, Istio 1.31.5 with SPIRE, OpenBao 2.5.4. Images built from the
  tested tree, digests in `slice/environment.json`; `envoy-runtime` is zone A's published image by digest
  (`sha256:2f4c63ba…`), as its Dockerfile's pinned apt versions no longer install.

Criterion: access denied when a control-plane component is unavailable; the failure detected and
alerted within 30 s; degradation documented; each of Policy Engine, TRAIN, SPIRE and OCM. The defined
behaviour per component, with its bound, is in [Fail-closed behaviour](../../fail-closed.md).

## Commands

```
KEEP=1 ENVOY_RUNTIME_IMAGE=<zone A's envoy-runtime digest> TOKEN_PATH_KIND_CLUSTER=claude-zt52 \
  scripts/verify-token-path-zone/verify.sh --out <slice>            # 29 PASS, no FAIL (slice/verdict.txt)
KUBE_CONTEXT=kind-claude-zt52 scripts/dev/kind-cert-manager-up.sh
KUBE_CONTEXT=kind-claude-zt52 ZONE_VALUES=deployment/helm/ztd/ci/demonstrator-values.yaml \
  TELEMETRY_ZONES=kind=kind-claude-zt52 scripts/install-zone/install.sh install
KUBE_CONTEXT=kind-claude-zt52 ZONE_VALUES=<slice>/zone.yaml scripts/install-zone/install.sh install otel-node otel-gateway
# the slice's zone file plus guard.values.metrics.scraper = the zone gateway
#   (spiffe://kind.facis-ztd.local/ns/ztd-mgmt/sa/otel-gateway, ztd-mgmt, app.kubernetes.io/name: otel-collector)
KUBE_CONTEXT=kind-claude-zt52 ZONE_VALUES=<zone with scraper> scripts/install-zone/install.sh install ztd-guard
kubectl apply -f scripts/verify-fail-closed-alerts/stand-ins.yaml
KUBE_CONTEXT=kind-claude-zt52 TCR=zt52-stand-ins/ztd-tcr VS=zt52-stand-ins/verification-service \
  scripts/verify-fail-closed-alerts/verify.sh --out <alerts>         # exit 0 (alerts/verdict.txt)
scripts/verify-observability/test-alert-rules.sh                    # promtool: SUCCESS, budgets below 30 s
```

Before the alert run, Prometheus held `ztd_guard_dependency_up{job="ztd-guard",zone="kind",
ztd_source="collector"}` = 1 for `policy_engine`, `key_set` and `token_store`: the gateway's scrape of the
guard through the mesh and the new egress opening worked.

## Observed

| Component taken away | Alert, firing after the fault | Access while away | Recovery |
|---|---|---|---|
| Policy Engine: `ztd-policy-evaluator` scaled to 0 at 15:24:26 | `ZtdGuardDependencyDown{dependency="policy_engine"}` at 15:24:45, **19 s**, in the alerts API and in `ALERTS{ztd_source="collector"}` | request `fail-closed-152446-1` answered 503 `TOKEN_RESOURCE_UNAVAILABLE`, `safeData` empty; the guard's decision at 15:24:46.99 `denied` `POL-PDP-UNAVAILABLE`; the protected resource holds no record of it | alert resolved 19 s after the scale back; the same caller served again (`fail-closed-152506-1`) |
| TRAIN resolver: Deployment `ztd-tcr` (stand-in) scaled to 0 at 15:25:07 | `TrainResolverDown` at 15:25:25, **18 s** | not measured here (see below) | resolved 11 s after the scale back |
| OCM verification service: Deployment `verification-service` (stand-in) scaled to 0 at 15:25:37 | `VerificationServiceDown` at 15:25:55, **18 s** | not measured here (see below) | resolved 11 s after the scale back |

Files: `alerts/timeline.md` and `alerts/verdict.txt` (the run's lines), `alerts/alert-*.json` (the alert as
the alerts API held it), `alerts/alerts-series-*.json` (the matching `ALERTS` series),
`alerts/attempts.jsonl` (every request and its answer; a served answer's data not kept),
`alerts/guard-decisions.jsonl` (the guard's decisions in the window, token subject left out),
`alerts/resource-log.jsonl` (the resource's records of the run's requests: the two served ones only),
`slice/verdict.txt`, `slice/environment.json`.

## Each named component

| Component | Denial | Alert within 30 s |
|---|---|---|
| Policy Engine | this run (kind, mesh); `scripts/verify-guard-catalogue` and `TestGuardFailsClosedPerDependency` (11 Dec) | this run, 19 s, in the deployed Prometheus |
| TRAIN | `CHAN-TRUST-UNREACHABLE` on kind ([3 Dec](../train-handshake-kind-2026-12-03/README.md), [8 Dec](../connector-channel-trust-list-read-kind-2026-12-08/README.md)) | this run, 18 s, on a stand-in |
| SPIRE | a new pod refused while SPIRE is away ([SPIRE outage, 17 Dec](../spire-outage-kind-2026-12-17/README.md)) | 16 to 21 s, same record |
| OCM (verification service, status list) | acquisition refused, resource not reached, on kind ([11 Dec](../scenario-hooks-kind-2026-12-11/README.md)) | verification service: this run, 18 s, on a stand-in; status list: `scripts/verify-observability` |

## Limits

- kind, one node; no zone was touched. Zone A's file sets the guard's scraper; the zone rollout is pending.
- TRAIN and the verification service were stand-ins (pause containers) of the Deployment names the rules
  select: the run proves the rule and the telemetry path, not the services. The rules fire on the loss of
  the last available replica; a replica that stays Ready while failing is not seen, and a resolver whose
  readiness fails is reported only after its probe's three failures. The zone entry's own trust-list read
  has no alert. Their denials are the earlier records above, not this run.
- SPIRE: refusal comes when a new SVID or connection is needed, not at the outage; connections opened
  before an SVID's expiry keep serving ([Fail-closed behaviour](../../fail-closed.md#spire)). Not re-run here.
- Prometheus sends alerts to no receiver: the firing state is the alert.
