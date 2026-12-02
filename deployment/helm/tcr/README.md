# Trust Content Resolver (TCR)

The zone's TRAIN Trust Content Resolver: Eclipse XFSC
[train/trusted-content-resolver](https://gitlab.eclipse.org/eclipse/xfsc/train/trusted-content-resolver)
1.0.5, unmodified, by digest (`TCR_IMAGE` in [pins.env](../../../scripts/tools/pins.env)). It runs in the
management plane as release `ztd-tcr` and answers `POST /tcr/v1/resolve`: it walks each trust-scheme
pointer's `_scheme._trust` PTR and URI records in DNS, validating DNSSEC itself, to the framework's
DIDs, resolves each `did:web`, fetches and verifies the trust-list credential its document names, and
returns the entry published under the request's `issuer`. The attested-channel gateway's TRAIN check
([TRAIN resolution at the handshake](../../../docs/train-resolve.md)) asks it over the umbrella's lane
`atls-gateway-to-tcr` ([docs/umbrella-chart.md](../../../docs/umbrella-chart.md)), whose destination this
chart's pods are (label `app.kubernetes.io/name=tcr`, service account `tcr`, Service `tcr` on `port`,
ClusterIP only, no ingress). The API is plain HTTP on the pod, under mesh mutual TLS between the two
sidecars (`<name>` PeerAuthentication STRICT); the gateway's `train.tcr` is
`http://tcr.<namespace>.svc.cluster.local:<port>`.

One pod, two containers:

- `tcr`, the resolver, configured whole through `SPRING_APPLICATION_JSON` from the ConfigMap `<name>`
  (upstream's own chart does the same). The chart sets what the TCR needs and closes what it does not:
  Spring Cloud Kubernetes off (no API token in the pod), the actuator reduced to `health` without
  details (upstream exposes every endpoint, the environment's values included), logs to stdout only.
- `did-web-driver`, the DID resolution: the TCR runs the Universal Resolver in process
  (`tcr.did.base-uri=local`) with one driver, `did:web`, the uport driver (`DID_WEB_DRIVER_IMAGE`) on
  loopback port 8081. No `uni-resolver-web`, no other DID method: every DID TRAIN publishes here is a
  `did:web`.

Readiness is `/actuator/health`, which is up only once the driver answers for `did:web`. Both
containers run as UID 65532 with a read-only root filesystem, no capabilities, no privilege
escalation and the runtime's seccomp profile; the TCR's scratch space is an `emptyDir` on `/tmp`.

**DNSSEC.** The TCR validates every answer itself (dnsjava's `ValidatingResolver`) from
`dns.rootAnchors`, IANA's root DS records for KSK-2017 and KSK-2024. Its built-in fallback holds
KSK-2017 only, which no longer signs the root's key set: with it alone every lookup fails. The
resolvers it asks (`dns.hosts`, required) must return the signatures; kind's cluster DNS drops them.
A bogus answer is no answer; an answer from an unsigned zone is taken as insecure, not refused
(upstream behaviour). The API answers a pointer with no DIDs the same way whether the zone proved the
records absent or the answer did not validate: the gateway refuses both as `CHAN-ZONE-UNKNOWN`.

| Value | Meaning |
|---|---|
| `name` | the Deployment and ConfigMap name, `ztd-…` (the zone's naming rule) |
| `image.repository`, `image.digest` | the TCR image, by digest only; default the pinned upstream 1.0.5 |
| `didDriver.image.repository`, `didDriver.image.digest` | the did:web driver, by digest only; default the pinned uport driver 7.1.1 |
| `port` | the API's port, the Service port (not 8081, the driver's) |
| `dns.hosts` | the resolvers asked, by address (required); they must return DNSSEC records |
| `dns.timeoutMs` | per query; a cold resolution walks the chain from the root |
| `dns.rootAnchors` | the root zone's trust anchors, DS records in zone-file form |
| `cacheTimeout` | how long a DID document and a trust list are kept; keep it below the gateway's `train.ttlSeconds` |
| `logLevel` | the TCR's log level (`DEBUG` logs every DNS answer and the HTTP exchanges) |
| `podAnnotations`, `nodeSelector`, `resources`, `didDriverResources` | as in the other workload charts |

## Egress

The TCR reaches outside the zone: the `dns.hosts` resolvers (UDP and TCP 53), and HTTPS to every
`did:web` host, every trust-list and credential URL a DID document names, and the JSON-LD contexts the
credential cites. The chart opens none of it: the namespace's egress is the zone's.

## Not here yet

- **Scan.** Trivy 0.74.0, HIGH and CRITICAL, on 2 Dec 2026: the TCR image 13 CRITICAL and 77 HIGH
  (Alpine 3.19.1, Tomcat 10.1.18, Spring 6.1.3, Netty, Bouncy Castle 1.76, and dnsjava 3.5.3 with
  CVE-2024-25638, a DNSSEC validation bypass, and the KeyTrap denials of service); the driver image
  8 CRITICAL and 26 HIGH (Wolfi packages, Node modules). Upstream has published no release since
  1.0.5 (February 2024). Neither image is built here, so the CI image gate does not cover them; the
  findings are recorded in [docs/evidences/tcr-kind-2026-12-02](../../../docs/evidences/tcr-kind-2026-12-02/README.md)
  and accepted for nothing beyond a kind proof.
- **Admission.** The management plane carries no admission label; an admission-labelled namespace
  would need both digests on the allow-list.
- **The pointer.** The trust list of `trust.facis.cloud` cannot be discovered through a TCR yet: the
  zone has no `_scheme._trust` PTR or URI record, `did:web:tspa.facis.cloud`'s document has no
  service endpoint (the TCR fails on a document without `service`), and the credential's
  `trustlistURI` is a `localhost` URL.

## From the zone file

No installer step yet: the zone installer does not install this chart. `ci/values.yaml` is a
render-only placeholder (a documentation address as resolver); `ci/refused/` holds the values the chart
refuses.
