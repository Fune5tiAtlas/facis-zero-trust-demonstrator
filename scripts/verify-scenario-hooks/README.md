# Live revocation and reset on kind

`verify.sh` proves the scenario-hook runner end to end on a throwaway kind cluster laid out like zone
A: the runner (`services/scenario-hooks`) drives the real status list, verification service, token
store, Participant and Protected Resource, all built from the working tree and running in the mesh.

```
scripts/verify-scenario-hooks/verify.sh [--out DIR]   # default .dev/scenario-hooks
KEEP=1 scripts/verify-scenario-hooks/verify.sh         # leave the cluster running
```

Needs docker, go, helm, kind, kubectl, curl, jq, openssl, python3 with PyYAML and bash 4 or later.

## Layout

- `ztd-data`: the token store (route `participant-reader` acquiring through `verification_outcomes`
  with the seeded holder), the connector, the Participant and the Protected Resource (both from the
  application-service chart, `POST /reset` admitted to the runner only), the runner, and PostgreSQL.
- `ztd-mgmt`: OpenBao in dev mode (transit), the status list, the verification service with its own
  PostgreSQL, and the seed Job.
- The four new releases use the values `scripts/install-zone/install.sh render` writes for a kind copy
  of zone A's file (`zone-kind.yaml` in the evidence), with this run's images, Secrets, trust domain
  (`cluster.local`, istiod's CA) and the issuers' names over them.

## What it checks

1. **Revoke** through the runner's HTTPS API: read-status 0, publish-status 1, read-status 1, the
   real 60 s cache wait, retire-fixture-token, verify-revocation `"revoked"`, the explicit acquisition
   refused `CRED-OUTCOME-NOT-VERIFIED` with cause `CRED-REVOKED`, and no request at the resource.
2. **Reset**: publish-status 0, read-status 0, the wait, both service resets, the Participant ready,
   the explicit acquisition activated.
3. **Refusals**: no or wrong bearer 401; TLS 1.2 refused; a `ztd-data` pod calling the runner's port
   gets no connection, or none that completes TLS; an ordinary mesh caller's `POST /reset` 403 on both services while its
   `GET /state` is served; another identity's status-list `PUT` and token-store `/internal/retire` and
   `/internal/acquire` 403; a replayed request id answered from the ledger (the resource reset once);
   an older generation `409 HOOK-STALE-GENERATION`.
4. **Fail closed**: with the status list scaled to zero and its cache expired, the acquisition is not
   activated and the resource is not reached.

Records in the output folder: `verdict.txt`, `calls.txt` (every runner call with its answer; no
token), `hook_request.txt` (the runner's ledger without bodies), `environment.json`, `images.txt`,
the install logs and `zone-kind.yaml`.

## Limits

- kind, not a zone: no Cilium, no SPIRE (istiod's own CA), no zone umbrella and so no namespace
  default deny; the mesh is STRICT in both namespaces. The charts' own NetworkPolicies and mesh rules
  apply; the runner's, the token store's and the two application services' egress are opened wide
  here (`egress: [{}]`), their mesh rules are not.
- A replayed request id returns the same JSON, not the same bytes: the ledger keeps the answer as
  `jsonb`, which orders the members anew.
- No load balancer: the positive calls reach the runner by `kubectl port-forward`, on the pod's
  loopback, which its sidecar does not intercept. The source-range rule is shown negatively only: a
  `ztd-data` pod calling the runner's port gets no connection, or one closed before TLS completes. The
  check does not show which control refused it (the runner's NetworkPolicy or its sidecar), and there is
  no same-path positive control: the admitted range is the documentation address `203.0.113.10/32`.
- FIXTURE trust: the verification service trusts the demonstrator issuer through a pinned trust list,
  not TRAIN. OpenBao runs in dev mode with its root token. No guard on the path: the explicit
  acquisition never calls the resource, and the resource's log is the evidence that nothing reached it.
- The holder Secret is the token store's credentials Secret (the seed Job's `secret.name` is set to
  it); zone A's file names a separate `seeded-credential` Secret, which the token store's install must
  then mount.
