# Shared helpers for the attestation-measurement checks (sourced).
# Needs: PROVISION_BIN (setup), python3, and root through sudo -n or docker for the unpacking.
need() { [ -n "${PROVISION_BIN:-}" ] && [ -x "$PROVISION_BIN" ] || { echo "UNVERIFIABLE: attestation-provision could not be built (setup)"; exit 77; }; }
need_root() { sudo -n true 2>/dev/null || { echo "UNVERIFIABLE: needs sudo -n to unpack layers as root"; exit 77; }; }
cleanup_dirs=()
cleanup() { for d in "${cleanup_dirs[@]:-}"; do [ -n "$d" ] && sudo -n rm -rf "$d"; done; }
trap cleanup EXIT
# mkimage OUT OWNER_UID: write an OCI image archive (one layer: a file owned by OWNER_UID, a file owned
# by root); prints its manifest digest sha256:HEX.
mkimage() {
	python3 -I - "$1" "$2" <<'PY'
import gzip, hashlib, io, json, sys, tarfile
out, uid = sys.argv[1], int(sys.argv[2])
def add(tf, name, data, uid=0, mode=0o644, typ=None):
    ti = tarfile.TarInfo(name); ti.uid = ti.gid = uid; ti.mode = mode; ti.mtime = 0
    if typ == "dir":
        ti.type = tarfile.DIRTYPE; tf.addfile(ti)
    else:
        ti.size = len(data); tf.addfile(ti, io.BytesIO(data))
lb = io.BytesIO()
with tarfile.open(fileobj=lb, mode="w", format=tarfile.PAX_FORMAT) as tf:
    add(tf, "app/", b"", 0, 0o755, "dir")
    add(tf, "app/owned", b"owned by someone\n", uid, 0o640)
    add(tf, "app/rootfile", b"root's\n", 0, 0o644)
raw = lb.getvalue()
layer = gzip.compress(raw, mtime=0)
sh = lambda b: hashlib.sha256(b).hexdigest()
cfg = json.dumps({"architecture": "amd64", "os": "linux", "rootfs": {"type": "layers", "diff_ids": ["sha256:" + sh(raw)]}, "config": {}}).encode()
man = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
  "config": {"mediaType": "application/vnd.docker.container.image.v1+json", "size": len(cfg), "digest": "sha256:" + sh(cfg)},
  "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip", "size": len(layer), "digest": "sha256:" + sh(layer)}]}).encode()
idx = json.dumps({"schemaVersion": 2, "manifests": [{"mediaType": "application/vnd.docker.distribution.manifest.v2+json", "size": len(man), "digest": "sha256:" + sh(man)}]}).encode()
with tarfile.open(out, "w") as tf:
    add(tf, "oci-layout", b'{"imageLayoutVersion":"1.0.0"}')
    add(tf, "index.json", idx)
    for b in (layer, cfg, man):
        add(tf, "blobs/sha256/" + sh(b), b)
print("sha256:" + sh(man))
PY
}
# scratch_root DIR [BRANCH]: copy the zone files, attestation files and TRAIN records into DIR;
# with BRANCH (a local git ref), take the zone files and records from it instead (read only).
scratch_root() {
	local dir=$1 ref=${2:-} f
	mkdir -p "$dir/deployment/helm/ztd/zones" "$dir/deployment/attestation"
	cp "$EVAL_ROOT"/deployment/attestation/zone-*.json "$dir/deployment/attestation/"
	for z in zone-a zone-b; do
		mkdir -p "$dir/deployment/train/measurements/trust.facis.cloud/$z"
		for f in deployment/helm/ztd/zones/$z.yaml deployment/train/measurements/trust.facis.cloud/$z/atls-gateway.json; do
			if [ -n "$ref" ]; then git -C "$EVAL_ROOT" show "$ref:$f" >"$dir/$f" || return 1
			else cp "$EVAL_ROOT/$f" "$dir/$f"; fi
		done
	done
}
CHECK="$EVAL_ROOT/scripts/attestation-provision/check-measurement.sh"
