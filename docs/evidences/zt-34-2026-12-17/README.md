# ZT-34 Proxy Integration: evidence of 17 December 2026

**Requirement.** The attested-TLS reverse proxy is configured from Kubernetes Ingress or Gateway API
resources, integrates with the service mesh for inbound routing to member services, and is
implemented in Go.

**Outcome.** Met on a local kind cluster. The Go attested ingress (`cmd/connector-gateway`,
`internal/connectorgateway`) takes its in-zone upstream from the `networking.k8s.io/v1` Ingress of its
class (`internal/connectorgateway/routes.go`). The chart installs it once (`ingress.routes.enabled`,
off by default). Creating, retargeting and deleting a route needed no Helm change. Delivery reached the
backend over the attested channel and then through Istio (STRICT mTLS). A peer that could not be
attested reached no backend.

| | |
|---|---|
| Run | 2026-12-17 16:14:49Z to 16:18:34Z (17:14:49 to 17:18:34 CET) |
| Branch | `dec/zt34-gateway-api-routes` on the fork `Fune5tiAtlas/facis-zero-trust-demonstrator` |
| Tested SHA | `fce0549fe10e1df305814ea23f73f127e58530b8` (clean tree) |
| Base | `merge/candidate-9dec` at `f2b2be42` |
| Gateway image | built from the tree, `sha256:00afc5c177b7030e5f8ddf1518c55868bf9e3cc2a1142f104c30e848d21b93d7` (local registry) |
| Values file | `values-routes.yaml`, sha256 `da06b86f…f7ddf`, installed once and never edited |
| Environment | kind v0.33.0, one node `kindest/node:v1.35.8`, Cilium 1.20.2, Istio 1.31.5 (sidecar), CMC cmcd v0.9.15 (sw driver), Go 1.27, Docker Desktop on macOS arm64 |
| BDD | `BDD_MODE=cluster go test -v ./internal/bdd -godog.tags=@ZT-34 -run '^TestFeatures$'`: 1 scenario passed, 3 steps passed, exit 0 (`bdd-result.txt`) |
| Runner | `scripts/verify-atls-gateway/routes.sh --out DIR`: 8 checks PASS, 0 failures (`verdict.txt`) |

## What ran

The BDD step for ZT-34 (`internal/bdd/proxy_routes_rows_test.go`) runs
`scripts/verify-atls-gateway/routes.sh`, then decides from the run's verdict, the gateway's decision
records and the refusal records. The script does the following:

1. It creates the kind cluster `ztd-zt34` (Cilium, Istio). It builds the gateway image from the tree
   and pushes it to a local registry.
2. It runs on the host the zone a and zone b attesters (cmcd, sw driver, generated fixtures). It also
   runs a third, foreign attester whose evidence no zone CA vouches for. The peer connectors on the
   host are egress roles of the same Go binary.
3. In `ztd-data` (sidecar injection), it creates the member services `echo-a` and `echo-b` on the lane
   (`ztd.facis.io/attested-route: ztd-atls`) and `echo-c` off it. A PeerAuthentication STRICT and an
   AuthorizationPolicy admit only `cluster.local/ns/ztd-data/sa/atls-gateway` on 8080.
4. It installs `deployment/helm/atls-gateway` once with `values-routes.yaml`. Every route change after
   that is a `kubectl apply` or `delete` of an Ingress (`route-lifecycle.yaml`).

## Observed

| Step | Expected | Observed |
|---|---|---|
| none | no Ingress: no delivery | `route_removed`; the attested peer was refused with `no_route`; counters 0/0/0 |
| create | Ingress `route` -> echo-a | generation 1, `route_applied` target `echo-a.ztd-data.svc.cluster.local.:8080`; reply `echo-a`; echo-a 1, echo-b 0 |
| change | same Ingress -> echo-b | generation 2 applied to `echo-b…:8080`; reply `echo-b`; echo-a still 1, echo-b 1 |
| delete | deleted; an Ingress of class `nginx` present | `route_removed`; no reply; counters unchanged |
| invalid | Service off the lane; Ingress with rules | `route_rejected` `invalid_destination` (gen 1), `unsupported_route` (gen 2); no delivery; echo-c 0 |
| refusal | route to echo-a in place | After an attested call through the route, three peers were refused at the ingress and echo-a received nothing from them. The first had the expected identity but evidence from the foreign attester, which verified the ingress during the attempt: refused as `atls: peer not attested`. The second had the wrong identity and the third was a plain TLS client: both refused as `atls: peer certificate identity rejected`. No channel was established (`refusal-decisions.jsonl`). |
| control | attested peer | reply `echo-a` again |
| mesh | members admit only the gateway | gateway SVID `spiffe://cluster.local/ns/ztd-data/sa/atls-gateway`, echo-a/echo-b SVIDs recorded; another workload was refused (`tcp.rbac.denied` 0 -> 1) (`mesh-identities.json`) |

The gateway's records are in `gateway-decisions.jsonl`. They show four channels `established` with
`mutual_attestation`, peer `spiffe://a/gateway` and TLS 1.3 (772), and each route decision with its
Ingress generation (`observed-generations.json`). Delivery counts per step are in
`backend-counters.tsv`.

## Files

`route-lifecycle.yaml` (the Ingress manifests in order), `observed-generations.json`,
`mesh-identities.json`, `backend-counters.tsv`, `verdict.txt`, `environment.json`,
`values-routes.yaml`, `gateway-decisions.jsonl`, `refusal-decisions.jsonl`,
`peer-{zone-a,zone-b,foreign}-decisions.jsonl`, `bdd-result.txt`. Not kept: fixture keys and
certificates, attester logs, and the trust anchors (passed with `--set-file`, not in the values file).

## Also verified

- Go unit tests: `go test ./internal/connectorgateway ./cmd/connector-gateway` pass. They cover the
  reconcile cases (class, shape, ExternalName, lane label, port list, target port, protocol, two
  Ingresses, API away) and a routed ingress over real attested channels. That test covers none, A, a
  retarget that cuts A's open stream, deletion, an API failure that fails closed and cuts the stream,
  recovery, and an unattested client.
- Chart renders: every `ci/*-values.yaml` renders. Routes stay off by default, and the static
  `ingress.upstream` path is unchanged.

## Limit

This is local kind evidence: one cluster, with the attesters and the peer connector on the host. The
gateway's startup check (`attestation.enabled`) was off because no zone attestation configuration was
installed. The lanes to DNS, istiod and cmcd were a kind stand-in for the umbrella's lanes. The zones
and OSC keep their Helm `ingress.upstream` configuration until a rollout enables
`ingress.routes.enabled`. Only the Ingress API is supported (not Gateway API), with a single Service
backend per class and namespace. FACIS merge and target rollout pending.
