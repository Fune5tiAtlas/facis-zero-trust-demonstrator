# ZT-52 SPIRE: fresh protected requests on an established session, on kind

Runs of 2026-12-17, 23:14 to 23:49 UTC (18 December, 00:14 to 00:49 CET), on a macOS workstation, on
one disposable kind cluster `claude-zt52` (Docker Desktop runtime), deleted after the runs. Branch
`claude/zt52-2026-12-17`.

## What changed

- **Guard** (`services/guard/svid.go`, `runtime.go`; image built at `26036716`,
  `sha256:71f2e24b85f472aa5a19d04e57128da9c966cde798555a04f92be6f6205bdb58`): with
  `config.svid_freshness` it refuses a request `503 MESH-SVID-EXPIRED` once the caller's certificate,
  as the guard's sidecar verified and forwarded it, or the guard's own SVID (its sidecar's admin
  `/certs`, read every 5 s) has expired; the decision event names both expiries.
- **zone-policy** `xfcc-sanitize-set`: `set_current_client_cert_details.cert: true` (mesh-wide).
- **guard chart**: `config.svid_freshness` on by default; `EnvoyFilter` `ztd-guard-connection-age`
  (the guard's pods only) ends each inbound HTTP connection after 30 s, so a caller reconnects with its
  renewed SVID once SPIRE is back.

The slice (`scripts/verify-token-path-zone`, 30 PASS) was installed from `1abaa5e7`; its tree was dirty
by one uncommitted line, `GOPROXY=http://host.docker.internal:8099,off` in the protected resource's
Dockerfile: the build fetched the same `go.sum`-verified modules from the host's module cache instead of
proxy.golang.org, which timed out. The guard was then reinstalled with the image above and the chart at
`0ba809a7` (the connection bound), and the observability stack installed as in
[the alerts record](../README.md). The runs used `scripts/verify-spire-outage/fresh-requests.sh` at
`002ec6c0` (A, B) and `263e1f53` (C, which adds `GUARD_FIRST`); their "uncommitted changes" were
documentation only (`docs/fail-closed.md`, `docs/bdd.md`).

```
HEALTHY_S=300 KUBE_CONTEXT=kind-claude-zt52 scripts/verify-spire-outage/fresh-requests.sh --out run-A
CALLER_FIRST=1 KUBE_CONTEXT=kind-claude-zt52 scripts/verify-spire-outage/fresh-requests.sh --out run-B
GUARD_FIRST=1  KUBE_CONTEXT=kind-claude-zt52 scripts/verify-spire-outage/fresh-requests.sh --out run-C
```

SVID lifetime 5 minutes (zones: 4 hours). The same caller (`operator` → the Participant → the guard →
the protected resource) asks every 2 s over the connections its proxy already holds; every request is
identified and kept (`attempts.jsonl`, `requests.tsv` with the resource's record count and the guard's
decision per request).

## Observed

| | run-A | run-B (guard replaced before the outage) | run-C (Participant replaced before the outage) |
|---|---|---|---|
| healthy traffic before the outage, across an SVID rotation | 254/254 served over 300 s | 152/152 over 180 s | 154/154 over 180 s |
| `SpireServerDown`, `SpireAgentDown` firing after SPIRE stopped | 17 s, 22 s | 20 s, 20 s | 17 s, 22 s |
| first credential to expire (from the guard's refusal) | caller's certificate on the connection, 23:24:54 (the guard's own 23:25:05) | caller's, 23:34:10 (own 23:35:45) | the guard's own, 23:45:07 (caller's 23:46:39) |
| requests before it / served | 119 / 119 (last 0.3 s before) | 99 / 99 (0.6 s before) | 101 / 101 (2.2 s before) |
| requests from it on / served | 29 / 0 | 68 / 0 | 66 / 0 |
| first refusal after the expiry | 1.9 s, `MESH-SVID-EXPIRED` `caller_svid_expired` | 1.6 s, `caller_svid_expired` | 0.0 s, `own_svid_expired` |
| refusals by the guard / before the guard | 22 / 13 | 52 / 22 | 4 / 68 |
| session reset 8 s after the expiry | a new connection (port 48136) carried the expired certificate (a resumed TLS session) and its 5 requests were refused by the guard, `caller_svid_expired` | the same (port 56594) | no new connection: the guard's expired certificate fails the handshake; 5 refused before the guard |
| refused requests with a record at the protected resource | 0 | 0 | 0 |
| served again after SPIRE's restore began | 33 s | 33 s | 33 s |

"Before the guard" is a request refused without a guard decision: once the connection's 30 s bound
ended it, a full handshake with an expired certificate fails. Every refused answer carried no resource
data. In run-A the connection in use at the expiry carried the Participant's previous certificate while
its proxy already held a newer one: the case the earlier record left open.

Found and kept (`found-without-connection-age/`): with the guard check and without the connection
bound, after SPIRE's restore the caller was still refused for more than 4 minutes, because its proxy
kept the connection set up with the expired certificate (the guard's refusal is an answer, not a
close). That is why the chart bounds the guard's inbound connections to 30 s.

## Limits

- kind, one node; SVID lifetime 5 minutes. In the zones refusal comes at the first SVID expiry, 2 to 4
  hours after SPIRE stops, not at the outage.
- The per-request check is the guard's, on the protected path. Other mesh paths (token store,
  connector, PostgreSQL) still check certificates only when a connection is set up.
- Resumption is inferred: a new TCP connection established after the expiry delivered the expired
  certificate to the guard, which a full handshake would have refused.
- The proof needs the guard image and chart and the zone-policy change together: without the forwarded
  `Cert`, the guard refuses every request `MESH-PAIR-DENIED`.
