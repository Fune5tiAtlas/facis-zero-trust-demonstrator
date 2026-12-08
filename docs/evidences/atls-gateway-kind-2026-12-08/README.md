# The two-zone attested channel on kind with the dialer that owns its connection

Run of 2026-12-08, 14:44:51 to 15:03:06 UTC, on a Linux amd64 workstation: two kind clusters
(`kindest/node` v1.35.8, one control-plane and one worker each, Cilium 1.20.2), each installed as a
participant zone with the enrolment server, the attester and the gateway, CMC v0.9.15, images built
from the working tree. The earlier form of commit `198bfaca`, before the rebase (tree clean), with the gateway's dialer closing its own connection in the mutual
mode (`internal/atls/conn.go`, `dialOwned`, since `e43f29e2`). Go 1.27.0 in a container.

**Rebase.** This run was made before the branch was rebased onto its final base, on the earlier form of commit `198bfaca` (same subject and patch, then a different hash). Everything the gateway image is built from (its Dockerfile, `go.mod`, `go.sum`, `cmd/connector-gateway` and the packages it imports) and the `atls-gateway` chart are identical in the two forms: `git diff` of those paths between them prints nothing.

The final base changed other inputs of this proof: `scripts/verify-atls-gateway/verify.sh` (a check that both roles run under the shared account `atls-gateway`), `scripts/install-zone/install.sh` and the `ztd` chart's default values and schema (`deployment/helm/ztd/values.yaml`, `values.schema.json`). The proof was not run again on the rebased tree. `environment.json` keeps the commit id of the earlier form, as the run wrote it.

```
scripts/verify-atls-gateway/verify.sh --kind --out .dev/verify-atls-gateway
```

## Result

All 45 checks passed (`verdict.txt`), the same steps as the
[run of 30 November](../attestation-provisioning-kind-2026-11-30/README.md) plus the TRAIN negatives.
With the changed dialer:

- each zone's egress gateway dialled the other zone's ingress: both ends recorded one channel with
  mutual attestation, TLS 1.3, the same binding and the peer identity each expected, and the caller's
  request was answered by the peer's echo, both ways;
- the refusals the dialing end takes part in still refuse and pass nothing: its own attester away
  (`atls: local attester unavailable`), a measurement that does not match, is not published, or has no
  trust list or resolver behind it (`CHAN-MEASUREMENT-MISMATCH`, `CHAN-MEASUREMENT-UNPUBLISHED`,
  `CHAN-ZONE-UNKNOWN`, `CHAN-TRUST-UNREACHABLE`), each recorded with no channel, no answer to the
  caller and no request at the echo;
- after each refusal the next call went through.

The measurements in this run are those of the images it built, published by the run in its own trust
lists; the measurements published for the delivered images are not changed by it.

## Files

`verdict.txt` and `environment.json` (commit, image digests, node image) as written by the proof;
`calls.txt` and the four gateway roles' decision records (`decisions-*.jsonl`).
The clusters, the registry and the images were deleted after the run.
