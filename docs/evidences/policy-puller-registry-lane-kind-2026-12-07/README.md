# The policy puller's lane to the registry: by name under Cilium, by address elsewhere, on kind

Runs of 2026-12-07, 16:46 to 16:57 UTC, on a workstation (Apple silicon; `kindest/node` v1.35.8,
Cilium 1.20.2, Helm 4.3.2, kind v0.33.0, kubectl 1.37.2), at commit `3779e09a` (tree clean).

Until that commit the chart of the policy puller (`deployment/helm/policy-puller`) opened the puller's
egress to every address on the registry's port (`ipBlock 0.0.0.0/0`). The lane now reaches the
registry and nothing else, in one of two forms, and the chart refuses to render one to every address:

| Form of the lane | Where | What the chart renders | Proof | Result |
|---|---|---|---|---|
| by name, `egress.cilium` | a zone, installed with `CILIUM=1` | a CiliumNetworkPolicy to the host of `package.repository` (`toFQDNs`), with the pod's DNS through Cilium's DNS proxy; no address | [`lane-cases.sh`](lane-cases.sh), records in `by-name/` | 7 cases passed, 16:53:37 to 16:56:47 UTC |
| by address, `egress.registryCIDRs` | a CNI that is not Cilium: kind's, with a test registry | a NetworkPolicy to the registry's addresses, one `/32` each | `scripts/argocd/kind-e2e.sh`, verdict in `by-address/` | 52 checks passed, 16:46:56 to 16:51:47 UTC |

Reproduce:

```
docs/evidences/policy-puller-registry-lane-kind-2026-12-07/lane-cases.sh . <dir>
BIN=<dir with kind kubectl oras cosign and the two charts> REPO_URL=<git url> REVISION=<ref> scripts/argocd/kind-e2e.sh
scripts/ci/check-policy-addresses.sh
scripts/ci/check-charts.sh deployment/helm/policy-puller
```

## Why by name on a zone

`scripts/ci/check-policy-addresses.sh` (ZT-25: no address in a policy) scans the chart as CI renders
it, and failed on the lane twice, on the key and on the address
(`check-policy-addresses-before.txt`, the tree before the commit, exit status 1):

```
FAIL deployment/helm/policy-puller: chart-policy-puller-values NetworkPolicy default/ztd-policy-puller-registry-egress: key ipBlock at spec.egress.0.to.0.ipBlock
FAIL deployment/helm/policy-puller: chart-policy-puller-values NetworkPolicy default/ztd-policy-puller-registry-egress: address 0.0.0.0/0 at spec.egress.0.to.0.ipBlock.cidr
```

The registry's own address in place of `0.0.0.0/0` would fail on the same key. By name the lane
writes no address, and the check passes (`check-policy-addresses-after.txt`, exit status 0):

```
deployment/helm/policy-puller: 1 policies, no undeclared address
```

The by-address form stays in the template for a CNI that selects a destination outside the cluster
by address only. `ci/values.yaml` renders the by-name form, so the renders the check scans carry no
address.

## By name, under Cilium

[`lane-cases.sh`](lane-cases.sh) creates a kind cluster with Cilium as the zones run it and two
registries on kind's network, each under a DNS name of its own: the registry (port 5000, and its debug
listener on 5001 as "another port") and another host (port 5000). A namespace `argocd` gets the three
namespace policies of `deployment/argocd/argocd-values.yaml` a puller pod lives under (default deny,
the lane within the namespace, the DNS lane; `by-name/namespace-policies.yaml`) and the lane as the
chart renders it for that registry (`by-name/lane.yaml`: it names `registry.puller-lane.test` and
holds no address). One pod per case then asks for one URL with curl, 10 s to connect:

| Case | The pod | Asks for | Wanted | Got |
|---|---|---|---|---|
| `registry` | the puller's labels, in `argocd` | the registry by name, port 5000 | an answer | HTTP 200 |
| `other-host` | the puller's labels, in `argocd` | the other host, port 5000 | no answer | no connection after 10 s (curl exit 28) |
| `other-port` | the puller's labels, in `argocd` | the registry by name, port 5001 | no answer | no connection after 10 s (curl exit 28) |
| `not-the-puller` | other labels, in `argocd` | the registry by name, port 5000 | no answer | no connection after 10 s (curl exit 28) |
| `control-host` | no policy, in `default` | the other host, port 5000 | an answer | HTTP 200 |
| `control-port` | no policy, in `default` | the registry, port 5001 | an answer | HTTP 200 |
| `registry-again` | the puller's labels, in `argocd` | the registry by name, port 5000 | an answer | HTTP 200 |

The two controls show that what the puller's pod could not reach was there to be reached. Each
request without an answer failed at the connection, not at the lookup (curl: `Failed to connect to
<name> port <port> after 10002 ms`): the lane lets every lookup through Cilium's DNS proxy, and holds
the connection to the registry's name and port. `by-name/transcript.txt` has each case with curl's
own words; `by-name/environment.json` the commit and the versions.

The cases ran twice on the clean tree, seven passed each time; the first cluster (16:46:56 to
16:50:11 UTC) was kept for the chart gate below, the records are the second's.

## By address, in the Argo CD proof

`scripts/argocd/kind-e2e.sh` runs on kind's own CNI, which selects the registry by address. It now
hands the installer the registry's address on kind's network (`POLICY_REGISTRY_CIDRS`), and has one
check more than the 51 it had: `the puller's lane goes to the registry's address and port only`, read
from the NetworkPolicy in the cluster (one `/32`, the registry's, port 5000/TCP). Through that lane
the puller then does what the proof already asked of it: it applies release A, refuses the tampered
package, applies release B, refuses the rollback and reports a stopped registry
(`by-address/verdict.txt`: 52 passed, none failed).

What differed from the CI job, on this machine: the puller image was built for `linux/arm64` (the
kind node's architecture; CI builds `linux/amd64`), the host's cosign and oras stood in for the pinned
Linux ones outside the publishing container, the package's `tar` ran in an `ubuntu:24.04`
container, and `sed -i` and `paste` were given the arguments their BSD forms want. Argo CD fetched the integration candidate the commit sits on (`ba0181ae`), since the commit
was on no remote yet: `deployment/admission` and `deployment/helm/admission-gitops`, the two paths the
cluster reads from Git and the proof compares with the checkout, are the same in both
(`git diff --quiet ba0181ae 3779e09a -- deployment/admission deployment/helm/admission-gitops`). In
`verdict.txt` the repository URL is written `<REPO_URL>` (three lines) and the registry's address on
kind's network `<registry address>` (one line).

## The chart gate

`scripts/ci/check-charts.sh --server-dry-run deployment/helm/policy-puller`, against the API server of
the first by-name cluster (it serves Cilium's CRDs, as CI's gate cluster does), 16:52:08 UTC:

```
policy-puller 0.1.0 (deployment/helm/policy-puller)
  ok    helm lint
  ok    helm template
  ok    helm install --dry-run=server
  ok    runtime chart boundaries
  ok    refuses lane-to-every-address
  ok    refuses no-lane
  ok    refuses port-zero
  ok    refuses registry-by-address
  ok    refuses two-forms
  ok    refuses wider-block
every chart passed
```

The six refusals are `deployment/helm/policy-puller/ci/refused/`: a lane to `0.0.0.0/0`, a block wider
than one address, neither form, both forms, a registry given by address where the lane is by name,
and port 0.

## What it does not show

- The puller itself under Cilium. The by-name cases are curl pods that carry the puller's labels, so
  they show what the lane lets such a pod reach; the puller ran only in the Argo CD proof, by address.
  The whole install with `CILIUM=1` and `POLICY_REPOSITORY` on a cluster with Cilium was not run.
- A zone. Neither participant zone runs the puller (both read the policy from Git), and nothing was
  installed on one. The lane's DNS rule names the ports 53 and 8053 of the cluster DNS pods; only 53
  was exercised here.
- That kind's CNI holds the by-address lane against another host. The Argo CD proof reads what the
  lane names and runs the puller through it; it has no case that must not be answered.
- The TLS server name. By name the lane opens the addresses the registry's name resolves to, and the
  namespace has no sidecar to hold the server name: another name served at those addresses is
  reachable on that port. Not exercised: each name here has an address of its own.
- A registry behind several addresses, or one whose address changes while a run lasts: one name, one
  address, and requests of a few seconds.
- The repo server's lanes, which this change leaves as they were: HTTPS to any address (Git on a
  public host, and the package), and a test registry's port from the installer.
- CI: the branch has no pull request, so no workflow ran on it. `linux/amd64` was not exercised.

The records: `by-name/transcript.txt`, `verdict.txt`, `lane.yaml`, `namespace-policies.yaml`,
`policies-in-cluster.txt` and `environment.json`; `by-address/verdict.txt`; and the two outputs of
`scripts/ci/check-policy-addresses.sh`, before and after. No secret is in any of them: the Argo CD
proof signs with keys generated for the run.
