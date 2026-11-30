# TRAIN backend review notes

The service supports `status`, `read` and `credential`. Live access defaults to off.
`status` always reports `canApply: false`. Issuer changes go through IF-06
review. The publication pipeline writes to TSPA and reads back the result.

## Checks

Run from the repository root with Node.js 22:

```sh
node --test services/train-configuration/backend.test.mjs
```

The suite uses the reference issuer fixtures and local HTTP servers. CI runs it
in the built image with external networking disabled, then runs the smoke check.
The smoke check exercises startup and a signed status request with live access off.

## Reason codes

The command endpoint uses the [v1 reason registry](../../docs/contracts/reason-codes.json).
It returns `CFG-NOT-AUTHORISED` when the bridge cannot establish an authorised
caller or when role, scope, CSRF or operation checks fail. Invalid or replayed
proofs receive HTTP 401. Disallowed operations and insufficient permissions receive
403. Oversized or malformed command envelopes return `CFG-SCHEMA-INVALID`.
An upstream token rejection uses `TOK-CLIENT-INVALID` when requesting the
token, or `TOK-INVALID` when presenting it. A failed upstream request returns
HTTP 502 to the bridge caller.

### Registry decisions requested

These cases currently carry a local `diagnostic` field where additional detail
is available. They do not introduce values into the shared reason-code registry.
Suggested entries for review:

| Proposed entry | Condition |
| --- | --- |
| TRAIN-BRIDGE-SIGNATURE | Missing or invalid bridge signature |
| TRAIN-BRIDGE-REPLAY | Reused nonce or invalid assertion time |
| TRAIN-LIVE-DISABLED | Live upstream access disabled |
| TRAIN-BUSY | Replay cache full or another read in progress |
| TRAIN-LIST-MISSING | Published list or credential resource missing |
| TRAIN-UPSTREAM-DENIED | Upstream service denies the read |
| TRAIN-UPSTREAM-UNAVAILABLE | Token or trust service unreachable, times out or fails |
| TRAIN-UPSTREAM-INVALID | Empty, oversized, malformed or inconsistent upstream response |

The signing key authenticates the bridge envelope. User session and CSRF
verification take place at the caller before signing.
