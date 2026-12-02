# train-writer — the single writer of a framework's trust list

The release that makes `scripts/train-writer/writer.py` the only component writing one framework's
TRAIN trust list ([TRAIN trust lists](../../../docs/train-trust-lists.md), D1 to D9; the loop and its
receipts in [scripts/train-writer](../../../scripts/train-writer/README.md)). Image:
`deployment/docker/train-writer`, deployed by digest only.

- **One writer.** A Deployment of one replica, strategy `Recreate`: a new pod starts only once the old
  one is gone, so two writers never run. No autoscaler, no disruption budget: the writer may be
  absent for a while, never doubled.
- **The checkpoint.** The ConfigMap `train-writer-<framework>`, rendered without data and kept on
  uninstall (`helm.sh/resource-policy: keep`); the writer bootstraps it and keeps it. The
  ServiceAccount `train-writer` may `get` and `update` that ConfigMap and nothing else.
- **Bootstrap refusal.** Without the framework file at the upstream head, without the trust list in
  the TSPA, or when `reconcile.sh verify` finds the list does not follow the file, the writer exits 2
  before writing anything; the pod is never ready, so `helm install --wait` fails.
- **Credentials.** OpenBao's Kubernetes auth role `train-writer` (an administrator adds it:
  `scripts/train-writer/openbao`), logged in with a projected token of audience `openbao`
  (10 minutes); the receipt App's key and the TSPA client are read from OpenBao on every pass and held
  in memory only. The chart creates no Secret.
- **Network (D8).** No ingress. Egress to the TSPA, the token endpoint and OpenBao by namespace and pod
  labels (a `NetworkPolicy`), and, in a `CiliumNetworkPolicy`, DNS through Cilium's DNS proxy, the
  Kubernetes API (entity `kube-apiserver`) and GitHub's `api.github.com`, `github.com` and
  `codeload.github.com` by name on 443. Nothing else: a cluster without Cilium cannot install it.
  Under a mesh, OpenBao's own allow rules admit only its bootstrap and verification identities
  (`deployment/helm/ztd-openbao`); the writer's identity needs a rule there too before it can log in.

| Value | Meaning |
|---|---|
| `framework` | the framework; its file is `deployment/train/trust-lists/<framework>.json` upstream |
| `upstream.repo`, `upstream.branch` | owner/name and branch whose commits are applied (default `main`) |
| `mirrorRepo` | owner/name of the submission repository the receipts are posted to |
| `githubApi` | default `https://api.github.com` |
| `tspa.url`, `tspa.tokenUrl` | the TSPA up to its context path; the token endpoint of the realm it trusts |
| `openbao.address`, `openbao.role` | OpenBao's address; the role (default `train-writer`) |
| `pollSeconds` | seconds between passes (default 60) |
| `image.repository`, `image.digest` | the writer's image, by digest |
| `networkPolicy.{tspa,keycloak,openbao}` | namespace, pod labels and port of each in-cluster destination |
| `networkPolicy.dns` | the cluster DNS's namespace and pod labels |
| `githubHosts` | the GitHub names the writer may reach |

`ci/values.yaml` carries documentation names and a placeholder digest for rendering only.

`scripts/train-writer/chart_test.sh` installs it on kind with Cilium, our patched TSPA and OpenBao in
dev mode with the administrator procedure applied, the image built and installed by digest, reading
an upstream branch on the real GitHub anonymously: the install refused without the file, without the
list and on drift; then installed, bootstrapped and ready; one replica, `Recreate`; the account's
permissions; each allowed destination reached and other names, another port of an allowed pod and a
pod of another namespace refused; no ingress.
