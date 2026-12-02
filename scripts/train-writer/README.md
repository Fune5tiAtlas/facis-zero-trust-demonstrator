# train-writer

The single writer of a framework's TRAIN trust list ([TRAIN trust lists](../../docs/train-trust-lists.md),
decisions D1 to D9 of the IF-06 issuer work).

## OpenBao access (D7)

The writer reads two secrets from the management plane's OpenBao (KV version 2 at `secret/`), and
nothing else:

| Path | Fields | Put by |
|---|---|---|
| `secret/train/receipt-app` | `app_id`, `private_key` (the receipt App's PEM key; the installation is looked up per repository) | the administrator; rotated by Daniel |
| `secret/train/tspa-client` | `client_id`, `client_secret` (OIDC confidential client with realm role `enrolltf`) | the administrator |

It logs in with the Kubernetes auth method, role `train-writer`: ServiceAccount `train-writer` of the
namespace `ztd-train`, a projected token of audience `openbao`, an OpenBao token of 10 minutes with
the policy [`openbao/train-writer.hcl`](openbao/train-writer.hcl) alone (read on those two paths). No
Helm release changes for it; an administrator adds it once:

```sh
kubectl apply -f scripts/train-writer/openbao/reviewer.yaml     # the token reviewer, auth-delegator only
kubectl -n ztd-mgmt get secret openbao-token-reviewer -o jsonpath='{.data.token}' | base64 -d > reviewer.jwt
kubectl -n ztd-mgmt get secret openbao-token-reviewer -o jsonpath='{.data.ca\.crt}' | base64 -d > ca.crt
BAO_ADDR=<OpenBao address> BAO_TOKEN=<administrator token> \
  REVIEWER_JWT_FILE=reviewer.jwt KUBERNETES_CA_FILE=ca.crt scripts/train-writer/openbao/role.sh
rm reviewer.jwt ca.crt
```

`role.sh` enables the Kubernetes auth method if it is not enabled, configures it with the reviewer's
token (the OpenBao server's own account keeps no `auth-delegator` binding), writes the policy and the
role, and prints the role. Then the secrets, from files, never on a command line:

```sh
bao kv put -mount=secret train/receipt-app app_id=<App ID> private_key=@receipt-app.pem
bao kv put -mount=secret train/tspa-client client_id=<client id> client_secret=@tspa-client.secret
```

**Rotation.** Generate a new key for the App on GitHub, `bao kv put` it as above (a new version; the
writer reads the current version on every pass), then delete the old key on GitHub.
**Revocation.** Delete the key on GitHub; `bao kv metadata delete -mount=secret train/receipt-app`
removes every version; `bao delete auth/kubernetes/role/train-writer` stops the writer's logins.

`openbao/role_test.sh` runs the procedure on kind against OpenBao in dev mode and proves the refusals:
another ServiceAccount, another namespace, another audience and the API server's default audience are
refused at login; a forbidden KV path, the metadata, a list and a write are refused; the receipt key
is read by the role and by no other role's token nor without a token; a rotated key is read at its
new version; a revoked token and a removed role read nothing.

```sh
BAO=/path/to/bao scripts/train-writer/openbao/role_test.sh
```
