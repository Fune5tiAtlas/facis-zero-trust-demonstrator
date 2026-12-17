# ZT-01 Secure Service Mesh: live mesh-coverage inventory (17 Dec 2026)

**Result: not met.** Zone A: every demonstrator workload running on 17 Dec is in the mesh under
STRICT mTLS with a SPIRE identity. Zone B: five TRAIN workloads are outside the mesh. IONOS: no
demonstrator workload is in the mesh, and eight run outside it. The workloads left out are listed
below. None of them is covered by a deviation for ZT-01, so the row stays **No**.

## The criterion

SRS Table 3, ZT-01: "The secure service mesh SHALL protect communication between all services
running for the Demonstrator." BDD catalogue: "All demonstrator service-to-service communication is
protected by the configured service mesh and untrusted paths are blocked."

## Run

| | |
|---|---|
| Read | 17 Dec 2026, 14:04:33–14:04:34 UTC (15:04 CET) for the objects; 14:12:15 UTC (15:12 CET) for the proxy logs |
| Branch | `claude/zt01-2026-12-17` on the fork; base `merge/candidate-9dec` at `f2b2be42aeb17fc81c9254fd873ba632daa57062` |
| Clusters | zone A (Kubernetes v1.35.6, trust domain `zone-a.trust.facis.cloud`); zone B (v1.34.7, `zone-b.trust.facis.cloud`); IONOS (v1.34.7, `ionos.trust.invalid`, ambient, no SPIRE) |
| Access | read-only: `kubectl get … -o json` and `kubectl logs` of the `istio-proxy` containers. There was no exec, port-forward, proxy or write. No image was built or deployed |

```bash
# per cluster: collect (read-only), then classify (files only)
scripts/verify-mesh-coverage/collect.sh <kubeconfig> <context|-> <private out dir>
python3 -I scripts/verify-mesh-coverage/inventory.py <cluster> <private out dir> > inventory-<cluster>.tsv
# exit 0 = every workload covered or excluded; 1 = at least one gap
python3 -I scripts/verify-mesh-coverage/test_inventory.py   # self-check of the classifier: ok
```

Observed exit status: zone A `0`, zone B `1`, IONOS `1`. The raw JSON stays in a private directory
and is not committed, because pod specs can hold environment values. The TSVs here hold names,
labels, identities and policy names only. They contain no address and no secret.

## How a workload is classified (`inventory.py`)

A row is one Deployment, StatefulSet, DaemonSet, CronJob or bare pod. The classifier records the
following for each row:

- **enrolment**: every running pod has an injected sidecar (the `istio-proxy` container and the
  injector's `sidecar.istio.io/status` annotation), or the pod is ambient (namespace
  `istio.io/dataplane-mode=ambient`, ztunnel present, no opt-out). Anything else is `none`;
- **identity**: `spiffe://<mesh trustDomain>/ns/<ns>/sa/<service account>`. On the zones it counts
  only when the live `ClusterSPIFFEID` (`plane-workloads`) selects both the namespace and the pod
  template. All 36 enrolled zone workloads are selected;
- **mTLS**: the effective `PeerAuthentication`, in order of precedence: workload selector,
  namespace-wide, mesh root. `portLevelMtls` exceptions are kept;
- **authorization**: the root and namespace `AuthorizationPolicy` objects that apply (each zone has
  `istio-system/default-deny`);
- **class**: namespaces declared as infrastructure in the repository are `excluded`, and the cited
  line is given in `exceptions.tsv`. Every other workload is a demonstrator workload, and it is
  `covered` only if it is enrolled, has STRICT mTLS effective and, on a SPIRE cluster, a SPIRE
  identity.

## Counts (rows; provider `kube-*` rows left out)

| Cluster | Demonstrator rows | Covered | Covered, entry port exempt | Gap | Excluded infrastructure |
|---|---|---|---|---|---|
| Zone A | 16 | 15 | 1 (attested ingress 8443) | 0 | 14 |
| Zone B | 25 | 18 | 2 (attested ingress 8443, `ztd-edge` 8443) | 5 | 15 |
| IONOS | 8 | 0 | 0 | 8 | 9 |

The exempt ports are the entries that take traffic from outside the cluster. Their mTLS is
`DISABLE` by design ([architecture](../../architecture.md), line 860: "outside → zone entry … mutual
TLS is off on the entry's port"). The rest of each of those pods is STRICT.

## Not covered (the exact list)

| Cluster | Namespace | Workloads | In-cluster paths the network layer admits (`uncovered-paths.tsv`) |
|---|---|---|---|
| Zone B | `ztd-train` | `tspa-service`, `keycloak`, `train-zone-manager`, `tspa-public`, CronJob `tspa-republish` (suspended) | `train-writer` (meshed) → TSPA and zone-manager APIs; `tcr` (meshed) → `tspa-public`; `ztd-edge` → `tspa-public`; any pod ↔ any pod inside `ztd-train` |
| IONOS | `ztd-observability` | `otel-entry`, `prometheus-server`, `jaeger` | entry → Prometheus and Jaeger (`allow-between-backends`) |
| IONOS | `ztd-orce` | `orce` | `ztd-edge` Traefik → ORCE 1880 |
| IONOS | `ztd-edge` | `ztd-edge-traefik` | → ORCE |
| IONOS | `keycloak` | `keycloak`, `postgres` | unrestricted: the namespace has no NetworkPolicy |
| IONOS | `xfsc-orce-dev` | `xfsc-orce` | unrestricted: the namespace has no NetworkPolicy |

Each item is also stated in `exceptions.tsv`:

- **TRAIN on zone B:** the repository mentions only the public role of `tspa-public`
  (architecture.md:815,863,881, outside the planes) and the zone manager's opt-out, in a chart
  comment (`deployment/helm/train-zone-manager/values.yaml:73-76`). Neither statement is a ZT-01
  deviation, and nothing covers `tspa-service` or `keycloak`.
- **IONOS:** `docs/umbrella-chart.md:126-131` puts the observability backends outside the mesh.
  `docs/adr/0018-service-mesh-on-the-demonstrator-cluster.md:113-115` says that the observability
  stack's in-cluster traffic runs under mesh-wide STRICT mTLS. The two documents contradict each
  other, and the live cluster matches the first. The enrolled namespaces `ztd-mgmt` and `ztd-data`
  run no pod. The root namespace has no default-deny `AuthorizationPolicy` (only the mesh-wide
  STRICT `PeerAuthentication`). ORCE (IF-08), Keycloak and the ingress are not declared anywhere as
  outside the mesh.

## Exclusions argued as out of scope

The following are infrastructure, not demonstrator services, and the repository declares them
outside the mesh: the Istio and SPIRE control planes (architecture.md:173-176,408,886), Argo CD
(887), Gatekeeper and the admission provider (886), the provider's `kube-*` components (889), the
diagnostic `source-ip-check` (891), and the wallet's static public edge, which reaches no address
(882, approved 4 Dec 2026). `cert-manager` on IONOS is excluded as a cluster add-on, but no
repository text declares it. That exclusion is weak, and it does not change the result.

## Traffic and refusal evidence

All 39 sidecar pods on the zones were read. Their proxies log only denials (Telemetry
`mesh-default`: `rbac_access_denied*` and `filter_chain_not_found`). Since the pods' current start
(15 Dec on zone A, 16 Dec on zone B), they logged **0** denial lines (`denial-log-read.tsv`). No
mutual-TLS call record could be read without exec or a proxy. For the covered rows, this bundle
therefore shows **configuration** (enrolment, SPIRE selection, STRICT, default deny), not traffic.
The traffic proof is the earlier proofs' (`scripts/verify-mesh-identity/README.md`,
`scripts/verify-ambient-mesh/README.md`). The archived-record reconciliation of 17 Dec
(`dec/proofs-2026-12-17-b@748250fd`, `docs/evidences/proofs-2026-12-17/ZT-01.md`) reached the same
conclusion from records.

## What would change the row

Each listed workload must be enrolled, or must get a ZT-01 deviation that names it with its reason,
and then be read again with these two commands. Enrolling `ztd-train` touches zone B, which is
frozen through the demo. Enrolling IONOS's `ztd-observability`, `ztd-orce`, `keycloak` and
`ztd-edge` in ambient mode is an operator change on that cluster. Both are outside this read-only
task.

## Limit

This is the deployment as inventoried at 14:04 UTC on 17 Dec 2026. Coverage of the covered rows is
read from configuration, with no traffic record. Identities are derived from the mesh trust domain
and the live `ClusterSPIFFEID`, not read from the proxies' certificates.
