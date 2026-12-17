# ZT-01 Secure Service Mesh: live mesh-coverage inventory (17 Dec 2026)

**Result: not met.** In zone A, every demonstrator workload running on 17 Dec is enrolled in the
mesh under STRICT mTLS, and SPIRE is configured to issue its identity. On zone B, the five TRAIN
workloads are outside the mesh, and the configured hop from the attested ingress to the entry
(`ztd-edge:8443`) has mesh mTLS switched off. On IONOS, no demonstrator workload is enrolled. On all
three clusters, the project's own admission provider runs outside the mesh, and no decision states
whether that is in scope. None of these items has a ZT-01 deviation. The row stays **No**.

## The criterion

SRS Table 3, ZT-01: "The secure service mesh SHALL protect communication between all services
running for the Demonstrator." BDD catalogue: "All demonstrator service-to-service communication is
protected by the configured service mesh and untrusted paths are blocked."

## Run

| | |
|---|---|
| Read | 17 Dec 2026, objects at 14:28:51–14:28:53 UTC (15:28 CET); proxy logs finished at 14:29:04 UTC (zone A) and 14:29:08 UTC (zone B) |
| Branch | `claude/zt01-2026-12-17` on the fork. Base `merge/candidate-9dec` at `f2b2be42aeb17fc81c9254fd873ba632daa57062`; the full tested SHA is in the final report |
| Clusters | zone A: Kubernetes v1.35.6, trust domain `zone-a.trust.facis.cloud`; zone B: v1.34.7, `zone-b.trust.facis.cloud`; IONOS: v1.34.7, `ionos.trust.invalid`, ambient mode, no SPIRE |
| Access | read-only: `kubectl get … -o json` and `kubectl logs` of the `istio-proxy` containers only. No exec, port-forward, API-server proxy or write; nothing was built or deployed |

```bash
# per cluster: collect (read-only; the out dir is made 0700 and refused inside the repository),
# then classify (reads files only)
scripts/verify-mesh-coverage/collect.sh <kubeconfig> <context|-> <private out dir>
python3 -I scripts/verify-mesh-coverage/inventory.py <cluster> <private out dir> > inventory-<cluster>.tsv
# exit 0: every workload covered or excluded; 1: a gap or an undecided scope; 2: an input unreadable
python3 -I scripts/verify-mesh-coverage/test_inventory.py   # self-check of the classifier: prints ok
```

Observed: the self-check prints `ok`. Exit status is `1` on zone A (the undecided admission
provider only), `1` on zone B and `1` on IONOS. Every input was readable. The raw JSON is kept out
of the repository because pod specs can carry environment values. The TSVs here hold names, labels,
identities and policy names only: no address and no secret.

## What a row says (`inventory.py`)

A row is one Deployment, StatefulSet, DaemonSet or CronJob. Every running pod is assigned to its top
owner (ReplicaSet to Deployment, Job to CronJob). A running pod whose owner is not a row gets a row
of its own (one static `kube-system` pod on IONOS), so no running pod goes uncounted.

- **Enrolment** is decided per pod. Every running replica must carry an injected sidecar (the
  `istio-proxy` container and the injector's `sidecar.istio.io/status` annotation), or every
  replica must carry istio-cni's capture mark for ambient mode
  (`ambient.istio.io/redirection: enabled`). Partial enrolment is a gap. A CronJob with no running
  pod is judged from its template only and is marked `template-only`.
- **Identity**: `spiffe://<mesh trustDomain>/ns/<ns>/sa/<service account>`. On the zones it is
  counted only when the live `ClusterSPIFFEID` (`plane-workloads`) selects both the namespace and
  the pod template. That makes the workload eligible for that SPIFFE ID. The SPIFFE ID is not read
  from the proxy's certificate.
- **mTLS**: the effective `PeerAuthentication` follows this precedence: workload selector, then
  namespace-wide, then mesh root. `UNSET` inherits from the next level, and the oldest object wins
  at a level. A port-level mode other than STRICT is reported, and the row becomes
  `covered-with-port-exception`.
- **Authorization** is recorded, not evaluated. The policies that attach to the workload are listed
  (each zone has the mesh-wide `istio-system/default-deny`). Their rules were not checked against
  the callers.
- **Status** is about the workload's own enrolment and its inbound mTLS. Calls a covered workload
  makes to an unenrolled destination are listed per path in `uncovered-paths.tsv`. Workloads in
  namespaces that the repository declares infrastructure are `excluded`, and `exceptions.tsv` cites
  the line that declares them. Where the scope is not settled by repository text, the row is
  `undecided` and counts against the row.

## Counts (rows; provider `kube-*` rows left out)

| Cluster | Demonstrator rows | Covered | Covered, port exempt | Gap | Undecided | Excluded |
|---|---|---|---|---|---|---|
| Zone A | 16 | 15 | 1 (attested ingress, 8443) | 0 | 1 | 13 |
| Zone B | 25 | 17 + 1 template-only (`ocm-wallet-renew`) | 2 (attested ingress 8443, `ztd-edge` 8443) | 5 | 1 | 14 |
| IONOS | 8 | 0 | 0 | 8 | 4 | 5 |

The attested ingress's 8443 port, on both zones, takes the peer zone's attested TLS from outside the
cluster. Mutual TLS is off there by design (`docs/architecture.md:860`). `ztd-edge`'s 8443 on zone
B is different, and is the first row of the next table.

## Not covered (the exact list)

| Cluster | What | Why it is not covered (`uncovered-paths.tsv`, `exceptions.tsv`) |
|---|---|---|
| Zone B | hop `ztd-atls-gateway-ingress` → `ztd-edge:8443` | The zone file names `ztd-edge:8443` as the attested ingress's upstream. Live, the entry is still in direct mode: a LoadBalancer Service, `ztd-edge-tls` DISABLE on 8443 and `ztd-edge-public` admitting any source there. The behind-channel mode the chart defines would keep the port STRICT with only the ingress identity admitted |
| Zone B | `ztd-train`: `tspa-service`, `keycloak`, `train-zone-manager`, `tspa-public`, CronJob `tspa-republish` (suspended) | not enrolled; admitted paths: `train-writer` → TSPA and zone-manager APIs, `tcr` → `tspa-public`, `ztd-edge` → `tspa-public`, and every pod to every pod inside the namespace |
| IONOS | `ztd-observability`: `otel-entry`, `prometheus-server`, `jaeger` | not enrolled; `allow-between-backends` admits every backend pod in both directions |
| IONOS | `ztd-orce`: `orce`; `ztd-edge`: `ztd-edge-traefik` | not enrolled; Traefik → ORCE on 1880 |
| IONOS | `keycloak`: `keycloak`, `postgres`; `xfsc-orce-dev`: `xfsc-orce` | not enrolled; the namespaces have no NetworkPolicy, so nothing isolates their ingress. Counting them as demonstrator services is a scope assumption |
| all three | `gatekeeper-system/ztd-admission-provider`; on IONOS also `cert-manager` | undecided: the admission provider is built by the project and Gatekeeper calls it outside the mesh. The cited line covers only API server → webhook. No repository text places `cert-manager` in or out of scope |

What the documents say about these items:

- **TRAIN on zone B.** The repository states the public role of `tspa-public` (outside the planes:
  architecture.md:815, 863 and 881). The zone manager's opt-out is stated only in a chart comment
  (`deployment/helm/train-zone-manager/values.yaml:73-76`). Neither is a ZT-01 deviation, and
  nothing covers `tspa-service` or `keycloak`.
- **IONOS.** `docs/umbrella-chart.md:126-131` places the observability backends outside the mesh.
  `docs/adr/0018-service-mesh-on-the-demonstrator-cluster.md:113-115` says the observability stack's
  in-cluster traffic runs under mesh-wide STRICT mTLS. The cluster matches the first document. The
  enrolled namespaces `ztd-mgmt` and `ztd-data` run no pod, and the root namespace holds no
  default-deny `AuthorizationPolicy`, only the STRICT `PeerAuthentication`.

## Exclusions argued as out of scope

These are infrastructure, declared outside the mesh, and not demonstrator services:

- the Istio and SPIRE control planes (architecture.md:173-176, 408, 886);
- Gatekeeper's controller and audit (886);
- the diagnostic `source-ip-check` (891);
- the wallet's static public edge, which reaches no address (882, approved 4 Dec 2026).

Two exclusions are scope assumptions, because the cited lines name only part of what they exclude:
`kube-*` (889, the provider's node-level agents) and Argo CD (887, its Git and API traffic, not its
internal calls). Neither changes the result.

## Traffic and refusal evidence

All 39 sidecar pods on the zones were read successfully (`log_read ok`). The mesh's Telemetry
(`mesh-default`) logs only denials, `rbac_access_denied*` and `filter_chain_not_found`. The current
proxy logs of those pods held **0** such lines (`denial-log-read.tsv`). Those logs begin at the
pods' current start (15 Dec on zone A, 16 Dec on zone B), so the window is limited to that. No
mutual-TLS call record can be read without exec or an API-server proxy. The covered rows therefore
rest on **configuration** (enrolment, SPIRE selection, STRICT, an attached default deny), not on
traffic. The earlier proofs (`scripts/verify-mesh-identity/README.md`,
`scripts/verify-ambient-mesh/README.md`) use their own stand-ins and do not fill this per-workload
gap. The archived-record reconciliation of 17 Dec reached the same "not met" conclusion from records
(`dec/proofs-2026-12-17-b@748250fd`, `docs/evidences/proofs-2026-12-17/ZT-01.md`).

## What would change the row

The row can change only after every listed item is fixed in one of two ways, then read again with
the two commands above:

- **enrolment**: the workload is brought into the mesh, or the entry is switched to behind-channel
  mode;
- **deviation**: a ZT-01 deviation names the item and gives its reason.

Two of these changes fall outside this read-only task:

- **zone B**: enrolling `ztd-train` and the entry's cutover change zone B, which is frozen through
  the demo;
- **IONOS**: enrolling `ztd-observability`, `ztd-orce`, `keycloak` and `ztd-edge` is an operator
  change on that cluster.

## Limit

This inventory covers the deployment as read at 14:28 UTC on 17 Dec 2026. Coverage is
configuration with no traffic record, and authorization rules were not evaluated. Identities are
SPIRE eligibility derived from the live `ClusterSPIFFEID` and the mesh trust domain. They were not
read from the proxies' certificates.
