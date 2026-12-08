# Attestation configuration

One file per zone: the measured containers whose values the zone's mock attestation evidence
carries and its reference values check. A change here is a change of the zone's measurements and
goes through review like any other. The format, the provisioning steps and the proof are in
[docs/attestation-provisioning.md](../../docs/attestation-provisioning.md).

The `rootfs_sha256` of each `atls-gateway` is still a mock value, the SHA-256 of
`facis-ztd <zone> atls-gateway rootfs 1`. `scripts/attestation-provision/check-measurement.sh` ties it
to the gateway image the zone pins (`deployment/helm/ztd/zones/<zone>.yaml`) and to the zone's TRAIN
record. The mock passes only with an image pinned before the image was measured, and the check says
`MOCK`. A new pin needs the value `attestation-provision rootfs` gives for that image, never a value
written by hand. That ties the published value to the image, but nothing measures the running
container, so the evidence stays a mock (ADR-0011). The OCI configuration in these files stays
declared. See [docs/attestation-provisioning.md](../../docs/attestation-provisioning.md), "The rootfs
digest and the pinned image".
