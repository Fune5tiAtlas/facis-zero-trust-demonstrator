# The IF-01 feed read by the ORCE from its chart, on kind: 9 Dec 2026

A run of `scripts/verify-if01-central-feed/kind.sh` on a workstation (Docker 28.5.1 on arm64), from
commit `7040a55d` with no uncommitted change ([`run.txt`](run.txt)). The reader is no longer only a
curl pod with the ORCE's labels: the ORCE itself is installed from its chart
(`deployment/helm/orce`, release `orce` in `ztd-orce`, the image named in `run.txt`) with the feed's
address and the copy of the bridge's CA, the values of
[docs/environments/ionos.md](../../environments/ionos.md), "The IF-01 feed", step 5
([`orce-install.txt`](orce-install.txt)). The record of 4 Dec
([README](../if01-central-feed-kind-2026-12-04/README.md)) used the curl reader only; its checks are
all run again here.

Verdict: **16 of 16** ([`verdict.txt`](verdict.txt)). The pods with their labels are at the end of
[`objects.txt`](objects.txt), with the ORCE Deployment's image.

## What is new in this run

| Check | Result |
|---|---|
| `orce-feed-environment` | The ORCE's process carries `FACIS_IF01_BASE_URL=https://ztd-feed-bridge.ztd-observability.svc:8443` and `NODE_EXTRA_CA_CERTS=/etc/ztd/if01-feed/ca.crt`, as the chart set them, and the mounted `ca.crt` has the bridge CA's SHA-256 ([`orce-environment.txt`](orce-environment.txt), [`orce-pid1.txt`](orce-pid1.txt)) |
| `orce-reads-feed` | Node.js in the ORCE's container reads `/v2/snapshot` of zone A's guard run: 200 over TLS 1.3, `as_of_seq` 2, panel `guard-a` allowed ([`orce-read.json`](orce-read.json)) |
| `runbook-verify` | The Verify of step 5, run as the runbook gives it, prints what the runbook says: `400 TLSv1.3 from_seq required` ([`runbook-verify.txt`](runbook-verify.txt)); the script stops before any check if the runbook's text differs from what it runs |
| `orce-needs-the-ca` | The same read with `NODE_EXTRA_CA_CERTS` removed is refused for the certificate, `UNABLE_TO_VERIFY_LEAF_SIGNATURE` ([`orce-read-without-ca.json`](orce-read-without-ca.json)) |
| `ca-only-for-the-feed` | Node.js in the ORCE's container, trusting the CA only through `NODE_EXTRA_CA_CERTS`, accepts a certificate the CA signed for the feed's name, and refuses one for `other-host.example.org` (`permitted subtree violation`) and one for `127.0.0.1` (`excluded subtree violation`) ([`ca-only-for-the-feed.json`](ca-only-for-the-feed.json)); the constraints as issued by cert-manager are in [`ca-name-constraints.txt`](ca-name-constraints.txt) |

The other eleven checks are those of 4 Dec. `reader-reads-snapshot` passes with the server
certificate that now names the Service's two fully qualified names only.

## How the test certificates of `ca-only-for-the-feed` were made

The CA's private key was read from its Secret into the run's temporary directory, used to sign the
three test certificates with `openssl ca` (valid from an hour before the workstation's clock), and
deleted with the test keys right after the probe. No key is in this record; `ca.crt` is the
throwaway cluster's CA certificate.

## What this record does not show

- The route on the IONOS cluster: nothing of it is installed there.
- A flow of the ORCE reading the feed: the reads are Node.js run in the ORCE's container with what
  the chart gave the process. No flow of the image reads the feed yet.
- The ORCE as it runs on amd64: the image is linux/amd64 and ran on this arm64 workstation under
  Docker Desktop's Rosetta, which starts node with `--no-opt -r /proc/.reset` before the image's
  own arguments ([`orce-pid1.txt`](orce-pid1.txt)); the image's entrypoint is `node` with
  Node-RED's `red.js`.
