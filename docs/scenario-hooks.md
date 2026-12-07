# Scenario-hook runner

The runner (`services/scenario-hooks`, chart `deployment/helm/scenario-hooks`) is the backend ORCE calls
when an operator resets the demonstrator or revokes the seeded credential
([Scenario decisions](scenarios.md#scenario-hooks)). It runs on zone A in the data plane (`ztd-data`) and
executes one named step per call against the zone's own services. The scenario lock, the operator's
role check (`ztd-operator`) and the run record stay in ORCE; the runner keeps every call it received.

Status (7 December 2026): the contract and the reset steps exist; the status-list, retirement,
verification and acquisition steps answer `503 HOOK-STEP-UNAVAILABLE` until their backends are deployed.
Not installed on any zone yet.

## Access

- One public listener, TLS 1.3 only (a TLS 1.2 handshake is refused), certificate for the entry's DNS
  name, behind a `LoadBalancer` whose `loadBalancerSourceRanges` is ORCE's egress range only. The chart
  refuses an empty range list and any range wider than /16 (so never `0.0.0.0/0`).
- `Authorization: Bearer <token>`, compared in constant time; the token is a Secret mounted as a file and
  read on every call, so a rotation needs no restart. Missing or wrong: `401 HOOK-UNAUTHENTICATED`.
- The port is outside mesh mutual TLS (port-level `DISABLE`, as for the zone entry); the pod's own calls
  to the zone's services go through its sidecar under its SPIFFE identity
  `spiffe://<trust domain>/ns/ztd-data/sa/scenario-hooks`.
- The Participant's and the Protected Resource's `POST /reset` admit that identity only
  (`resetCallers` of the application-service chart); their other paths keep their callers.

## Request

`POST /steps/{name}`, body (unknown fields refused, at most 64 KiB):

```json
{"requestId": "…", "scenarioId": "…", "generation": 7,
 "operator": {"preferredUsername": "…", "subject": "…"}, "value": …}
```

- `requestId`, `scenarioId`: `[A-Za-z0-9._:-]{1,128}`. `generation` >= 1. The operator is the one ORCE
  authenticated; the runner records it.
- Idempotent by `requestId`: the same request again returns the first answer without running the step; the
  same id with a different body or step is `409 HOOK-REQUEST-CONFLICT`. A call still running, or one
  interrupted before its answer was kept, is `409 HOOK-REQUEST-IN-FLIGHT` and needs a recovery reset.
- A `generation` lower than the newest the runner has seen is `409 HOOK-STALE-GENERATION`, so a late reset
  cannot undo a newer revoke.
- Every call is kept (table `hook_request`) before its step runs, and its answer is kept before it is sent;
  an answer that cannot be kept is not sent as success (`500 HOOK-RECORD-FAILED`).

## Answer

`{"requestId", "step", "value"}` on 200; `{"requestId", "step", "error": {"code", "detail"}}` otherwise.
A backend's non-200 answer, a malformed body or a timeout is `502`/`504 HOOK-STEP-FAILED` or
`HOOK-BACKEND-UNREACHABLE`, naming the backend's reason, never its body.

| Step | Value in | Value out | Backend |
|---|---|---|---|
| `cache-expiry` (alias `fixture-cache-expiry`) | `{statusListSeconds, trustListSeconds?}` | `true` after the wait | waits at least the configured status-list TTL (60 s); `trustListSeconds` > 0 is `400 HOOK-STEP-UNSUPPORTED` (no measurement restore here) |
| `reset-resource` | none | `{status: "reset", seedVersion: "v1"}` | Protected Resource `POST /reset` |
| `reset-participant` | none | `{state: "idle", history: [{state: "idle", reason: "reset"}]}` | Participant `POST /reset`; `503 reset_wait_timeout` fails the step |
| `observe-bootstrap` | none | `"ready"` | Participant `GET /state` until `mode=token, state=ready`; `failed_*`, sample mode or the timeout fail |
| `publish-status`, `read-status` | `0`/`1`, none | none, `0`/`1` | status-list service (not deployed: 503) |
| `retire-fixture-token` (alias `retire-token`) | profile | `true` | token store `POST /internal/retire` (not wired: 503) |
| `verify-revocation` | none | `"revoked"` | verification service (not deployed: 503) |
| `acquire-route` | none | the refusal | token store explicit acquisition (not deployed: 503) |

Unknown step names are `404`.

## Configuration

Flags or `SCENARIO_HOOKS_*`: `--addr` (`:8443`), `--ops-addr` (`:9090`, `/healthz`, `/readyz` with a
database ping), `--tls-cert-file`, `--tls-key-file`, `--bearer-file`, `--database-url`, `--participant-url`,
`--resource-url`, `--status-list-seconds` (60), `--bootstrap-timeout` (120s). One replica.
