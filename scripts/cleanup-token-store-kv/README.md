# Token-store KV cleanup (one-off)

Before the orphan sweep took the values of `retired` and `failed` rows, every renewal left its
upstream token value in OpenBao KV for good: each value is two files of OpenBao's file storage (its
metadata and its version), so a route renewed every 75 s adds about 2,300 files a day. On zone B the
mount reached 30,694 values, the 65,536 inodes of the storage volume ran out and every OpenBao write
failed. The sweep itself could not help: listing 30,694 ids is a 1.2 MB answer, above the 1 MiB the
client reads, so each run failed at once (`orphan sweep failed`, logged without its cause).

A store built with the fix drains the backlog itself, a part every 5 minutes. `cleanup.sh` removes
it at once, and works whatever build the store runs.

## What it deletes

Exactly what the fixed sweep would delete, nothing else:

- a value whose row is neither `active` nor `renewing` and has not changed for 10 minutes;
- a value with no row at all, created more than 10 minutes ago.

A value whose row is live or changed in the last 10 minutes, a value without a row younger than 10
minutes and anything under the prefix that is not a token id are kept. Deletion is of the metadata
path, so every version and the metadata go. The rows stay: they are history.

It never reads a `data/` path, so no token value is read, and it prints counts only, never an id or
a value. The OpenBao token is read from a file per request and passed to curl in a header file,
never on a command line. The database is only read, in a read-only transaction.

The fixed sweep decides under the token's advisory lock; the script does not take it. For a `retired`
or `failed` row it needs none, such a row never becomes live again. For a value without a row the
10-minute age stands in for it: an activation transaction is bounded to seconds
(`statement_timeout`, `idle_in_transaction_session_timeout`).

## Running it on zone B

Dry run first; it changes nothing. You need `kubectl` for the zone, `curl`, `jq`, and an OpenBao
token limited to the store's prefix, for example from this policy (applied by the OpenBao owner,
the token short-lived, revoked afterwards):

```hcl
path "secret/metadata/ztd/m3/zone-b/upstream"   { capabilities = ["list"] }
path "secret/metadata/ztd/m3/zone-b/upstream/*" { capabilities = ["read", "list", "delete"] }
```

```bash
export KUBECONFIG=<zone B kubeconfig>
# The store's kv_prefix, from its acquisition configuration:
kubectl -n ztd-m3-b get configmap ztd-token-store-acquisition -o jsonpath='{.data.acquisition\.json}' | jq -r .kv_prefix
kubectl -n ztd-mgmt port-forward svc/ztd-openbao 8200:8200 &

scripts/cleanup-token-store-kv/cleanup.sh \
  --openbao-url http://127.0.0.1:8200 \
  --token-file ~/.ztd/kv-cleanup.token \
  --kv-prefix ztd/m3/zone-b/upstream \
  --psql "kubectl -n ztd-m3-b exec -i deploy/ztd-postgres -c postgres -- psql -U postgres -d requester"
```

Check the counts, then run the same command with `--apply`. It prints one JSON line:

```json
{"prefix":"ztd/m3/zone-b/upstream","values":3008,"kept_live_or_recent":3,"kept_young_without_row":5,"deletable_retired_or_failed":3000,"deletable_orphans":0,"apply":false}
```

With `--apply` it adds `deleted` and `delete_failed` and exits non-zero if any deletion failed; a
rerun picks up what is left. Deletions run one at a time: about 25 ms each against a local OpenBao,
more through a port-forward, so 30,000 values take some 15 to 30 minutes. A dry run afterwards shows
what stays. Then check the storage, read-only:

```bash
kubectl -n ztd-mgmt exec ztd-openbao-0 -c openbao -- df -i /openbao/data
```

## Verified locally

Against OpenBao 2.5.4 with file storage and PostgreSQL in containers, with a token from the policy
above: 3,002 `retired` rows (two changed just now), one `active` row, a value for each and five
values without a row. The dry run reported the line above; `--apply` deleted 3,000 values; the
mount went from 6,186 files to 186, and the live and the two recent values stayed readable. Ten minutes later a dry run counted the two
now-old retired values and the five values without a row as deletable; `--apply` deleted those 7 and
left the live value alone.
