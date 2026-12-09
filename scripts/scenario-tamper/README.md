# Tamper scenario hook

The hook behind `POST /scenario/tamper` ([Scenario decisions](../../docs/scenarios.md#tamper)): for the
tampered-measurement journey it replaces the published measurement of `gateway-b` by a value outside
its set, and afterwards puts the baseline back. It ships in the first-party ORCE image
(`deployment/docker/orce/Dockerfile`) as three parts:

| Part | Where | What it does |
|---|---|---|
| Flow | `flows/lifecycle.json`, tab *ZTD scenario hooks* | Routes the three endpoints to the node |
| Node | `ui/nodes/ztd-scenario-tamper/` | Validates the call, verifies the viewer's access token and role, starts the worker, answers |
| Worker | `scripts/scenario-tamper/tamper.sh` | Baseline check, the writer's Lease, the replacement through `scripts/train-publish/publish.sh`, read-backs, cache window, restore |

## Endpoints

All three sit behind the image's HTTP Basic credential for flow endpoints, and each call carries the
viewer's Keycloak access token in `X-Forwarded-Access-Token`, forwarded by the UI backend.

| Call | Body | Role |
|---|---|---|
| `POST /scenario/tamper` | `{"requestId", "gateway": "gateway-b", "measurement": "<64 lowercase hex>"}` | `ztd-operator` |
| `POST /scenario/tamper/restore` | `{"requestId"}` | `ztd-operator` |
| `GET /scenario/tamper?requestId=<id>` | | `ztd-operator` or `ztd-observer` |

The restore is the tamper hook's half of reset step 2. It has its own endpoint because this image has
no `POST /scenario/reset` yet; a reset calls it, or runs the worker's `restore`.

## The order of a call

1. **Shape.** A body that is not the object above is `400 HOOK-REQUEST-INVALID`.
2. **Viewer.** The token is verified against the realm's keys: RS256 signature, issuer, audience
   `ztd-ui`, expiry ([Identity model](../../docs/identity-model.md#tokens-and-claims)). No usable token is
   `401 HOOK-UNAUTHENTICATED`. A viewer without exactly the operator role is `403 UI-NOT-AUTHORISED`.
   In both cases the worker is not started.
3. **Baseline** (tamper). The gateway's entry is read from the public trust list. It must hold exactly
   one `TEEM-sha256` value, that of the gateway's measurement record, and the verifier must accept the
   running gateway under it: the probe opens one new channel and the verifier's own record must say
   `established` through this entry against one expected value. Otherwise `409`, and nothing was
   changed. A measurement already in the set is `400`. A tamper already recorded and not restored is
   `409 TAMPER-SCENARIO-LOCKED`.
4. **Answer.** `202` with the baseline. What follows runs in the background and is read with the status
   call: the job's events and its final result.
5. **Replacement.** With `TAMPER_LEASE` set, the trust-list writer's Lease is taken first (below). The
   whole set is replaced through the measurement publisher (`publish.sh prune`) and read back from the
   public list.
6. **Cache window.** `TAMPER_TTL_SECONDS` is waited out and the entry read again. The run that follows
   opens the new channel; the hook opens none after the replacement.

The restore takes the Lease again if it was lost, publishes the baseline back unless it is already
there, reads it back, waits the cache window, and passes only when the probe shows the verifier
accepting the gateway under the baseline. Then it releases the Lease. An entry that holds neither the
tampered value nor the baseline was written by someone else: it is left alone and the restore is
refused (`409 TAMPER-ENTRY-CHANGED`). While a restore has not succeeded the lock stays.

Any operator may restore, not only the one who tampered. The archived run names both and says
whether the lock was taken over (`takenOver`). A restore by another operator is the part of the
contract's recovery reset that restores the measurement, not the whole reset.

A restore with no tamper recorded is not an error, but it does not answer from the missing record
alone. It reads each gateway's entry from the public list, compares it with the gateway's measurement
record, and reads the Lease's holder. If an entry holds one value that is not its record's, or the
Lease still names a scenario, a tamper is in place and its record was lost: `409 TAMPER-STATE-LOST`,
nothing is written, and the answer shows the record's value beside the published one. The recovery
is by hand: publish the gateway's measurement record with the publisher (`publish.sh prune`) and
clear the Lease's holder.

## Answers

| Status | Code | Meaning |
|---|---|---|
| `202` | | Baseline accepted, the change is running |
| `200` | | Status; or a restore with nothing recorded and nothing left of a tamper, with what it read |
| `400` | `HOOK-REQUEST-INVALID` | Malformed call, a gateway outside the list, a measurement in the published set |
| `401` | `HOOK-UNAUTHENTICATED` | No valid access token of the viewer |
| `403` | `UI-NOT-AUTHORISED` | The viewer does not hold `ztd-operator` |
| `409` | `TAMPER-BASELINE-NOT-SINGLE` | No published value, or more than one (a rollout) |
| `409` | `TAMPER-BASELINE-MISMATCH` | The entry is not the gateway's measurement record |
| `409` | `TAMPER-BASELINE-NOT-REPORTED` | The verifier does not accept the running gateway under the published value |
| `409` | `TAMPER-SCENARIO-LOCKED` | A tamper is recorded and not restored, or a restore is running |
| `409` | `TAMPER-ENTRY-CHANGED` | Restore: the entry is neither the tampered value nor the baseline |
| `409` | `TAMPER-STATE-LOST` | Restore: nothing is recorded, but an entry holds one value that is not its record's, or the Lease names a scenario |
| `409` | `HOOK-REQUEST-CONFLICT` | The `requestId` was already used |
| `502` | `TAMPER-LEASE-FAILED`, `TAMPER-LIST-UNREADABLE`, `TAMPER-PUBLISHER-FAILED` | Nothing was changed |
| `502` | `TAMPER-NOT-PROVEN`, `TAMPER-RESTORE-NOT-PROVEN` | A write or its read-back was not proven: run the restore |
| `503` | `HOOK-STEP-UNAVAILABLE`, `HOOK-AUTH-UNAVAILABLE` | The hook or the realm's keys are not configured or not reachable, or the probe could not run (it could not read the caller or the gateway's log): nothing changed |

## Records

Every tamper and restore the worker receives, refused or not, is one line of `<state>/calls.jsonl`:
the operator's `preferred_username` and subject, the input, the baseline, the times, the outcome and
the value read back. A status read is not a call of the hook and is not recorded. A restored scenario
is archived whole under `<state>/runs/<requestId>.json`. Calls refused before
the worker (shape, token, role) are kept in the flow context under `scenarioTamper.refused` and logged
as one JSON line each. No token and no secret is written anywhere.

`<state>/state.json` is the scenario lock: it exists from the baseline check to the successful
restore and names its holder and the baseline. The state directory must outlive a restart of ORCE:
it is the only place the baseline and the lock are kept. `deployment/helm/orce` mounts no volume
there today, so on that chart a restart of the container during a scenario loses both; the restore
then answers `409 TAMPER-STATE-LOST` (above) and the baseline goes back by hand.

## The trust-list writer's Lease

Every TSPA write rewrites the whole list with no precondition, and the trust-list writer
(`scripts/train-writer`) may write at any pass. With `TAMPER_LEASE=<namespace>/<name>` the hook holds
the writer's own Lease from the tamper to the end of the restore:

- it swaps the Lease to itself by compare-and-swap on the `resourceVersion` it read, and tries again
  on a conflict, never forcing it;
- when the holder it replaced was live, it waits `TAMPER_LEASE_QUIET_SECONDS` (90 s: the writer's lease
  duration minus its clock-skew margin) before its first write, after which every request of a writer
  pass in flight has been executed or discarded;
- it checks the Lease again immediately before each write;
- the writer finds the Lease held and ends each pass with `not-leader`, writing nothing;
- after the restore's positive check the hook clears the holder, and the writer's next pass takes it.

The hook's account needs `get` and `update` on that one Lease, and nothing else of the writer's. Without
`TAMPER_LEASE` no other writer is excluded, and the result says so.

## Configuration

| Variable | Meaning |
|---|---|
| `ZTD_VIEWER_ISSUER` | The realm's issuer, as the tokens carry it. Without it every call is `503` |
| `ZTD_VIEWER_JWKS_URL` | The realm's keys: an `https:` or `http:` URL, or a `file:` URL of the same document. Default: the issuer's `/protocol/openid-connect/certs` |
| `ZTD_VIEWER_AUDIENCE` | Default `ztd-ui` |
| `TAMPER_GATEWAYS` | JSON file: `{"gateway-b": {"record": "<path of its measurement record>"}}` |
| `TAMPER_PROBE_CMD` | Command that opens one new channel and prints the verifier's decision record. `probe-kubectl.sh` is one, for a cluster where the hook's account may exec into a caller and read the verifying gateway's log |
| `TAMPER_STATE_DIR` | Default `/data/scenario-tamper` |
| `TAMPER_TTL_SECONDS` | The verifier's trust-list cache window. Default 300 |
| `TAMPER_LIST_URL` | The public trust list. Default: the TSPA's own read endpoint |
| `TAMPER_LEASE`, `TAMPER_LEASE_QUIET_SECONDS`, `TAMPER_LEASE_SECONDS`, `TAMPER_LEASE_KUBECONFIG` | The writer's Lease, above |
| `TSPA_URL`, `TSPA_FRAMEWORK`, `OIDC_TOKEN_URL`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` | The measurement publisher's own ([scripts/train-publish](../train-publish/README.md)) |

## Checks

```sh
scripts/scenario-tamper/tamper_test.sh          # the worker against the TSPA stand-in, the real publisher in between;
                                                #   one case needs /proc, so run it on Linux too (it runs inside the ORCE image)
node --test ui/nodes/*/test/*.test.mjs          # the node and the token verification
ORCE_IMAGE=<image> scripts/verify-atls-gateway/train-tamper-hook.sh --out <kept run>   # two kind zones, through the image
```

## Not done here

- The hook needs to reach the TSPA's write port and the writer's Lease. On the two kind zones the ORCE
  pod reaches both. Where ORCE runs on another cluster than the TSPA, the worker has to run beside the
  TSPA, or a path to it has to be opened; that is a deployment decision, not made here.
- The trust-list entries of measurements carry no `managed-by` marker, so the hook recognises its
  entry by the publisher's entry UUID and the record's lookup key, not by a marker.
- `gateway-a` is refused, as in the contract.
