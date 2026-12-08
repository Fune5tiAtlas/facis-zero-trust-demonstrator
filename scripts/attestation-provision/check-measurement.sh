#!/usr/bin/env bash
# Check — the rootfs digest each zone publishes for its atls-gateway belongs to the image the zone
# pins (docs/attestation-provisioning.md, "The rootfs digest and the pinned image").
#
# For each zone in deployment/attestation, it reads three files:
#   - deployment/helm/ztd/zones/<zone>.yaml: the gateway image the zone pins by digest
#     (atlsGateway.values.image);
#   - deployment/attestation/<zone>.json: rootfs_sha256 of the component atls-gateway;
#   - deployment/train/measurements/trust.facis.cloud/<zone>/atls-gateway.json: the TRAIN record.
# The record must name the pinned image (repository@digest), the zone and the component, carry the
# zone file's rootfs digest, and carry the template hash and configuration hash that
# attestation-provision computes from the zone file (render and record). These checks need no image
# and always run.
#
# Then the rootfs digest itself. While it is the declared mock value,
# sha256("facis-ztd <zone> atls-gateway rootfs 1"), the check passes only when the pinned digest is
# one of those listed below as pinned before the image was measured, and prints "MOCK: <zone> ...";
# with any other pinned digest it fails, so the first pin of a new image needs a real value. A value
# that is not the mock is measured: the image is pulled by its digest, saved, and given to
# `attestation-provision rootfs`, run as root (sudo -n when the caller is not root); the value must
# be what that prints, and the check fails when the image cannot be measured. This ties the
# published value to the image; nothing measures the running container (ADR-0011).
#
# Not checked: deployment/helm/atls-gateway/ci/values.yaml, which renders the chart alone with a
# placeholder image (sha256:000...) and is never installed.
#
# Usage: check-measurement.sh [--root DIR] [--provision BIN]
#   --root DIR       read the three files of each zone under DIR (default: this repository)
#   --provision BIN  an attestation-provision binary (default: built from this repository with go)
# Environment: DOCKER, the docker command (default "docker"). Needs python3 with PyYAML, and docker
# and root (or sudo -n) when a value is not the mock. Prints each check; exits 1 when one fails.
set -euo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
root=$repo
provision=""
while [ $# -gt 0 ]; do
	case $1 in
	--root) root=$(cd "$2" && pwd); shift 2 ;;
	--provision) provision=$2; shift 2 ;;
	*) echo "usage: $0 [--root DIR] [--provision BIN]" >&2; exit 1 ;;
	esac
done
docker=${DOCKER:-docker}
component=atls-gateway

# The gateway image digests the zones pinned before the image was measured: with them, and only with
# them, a zone may still publish the declared mock value. The first is the image of the candidate
# when the check was added; the second the image the channel in both directions pins. No digest is
# ever added here for an image built after the check: such an image is measured. The allowance has no
# end date and covers every zone, so it is removed in the change that pins the first measured gateway
# image: that change empties this list, and from then on the mock value fails in every zone.
pinned_before_measurement=(
	sha256:a23205b9d5d35bce0e1eba09bc4d63f740836186a52c620592e460da43b280bd
	sha256:fcf37c4962cc013269accd887fe6a39a6f9021490966c5e3a79997b65117b0cd
)

work=$(mktemp -d "${TMPDIR:-/tmp}/check-measurement.XXXXXX")
trap 'rm -rf "$work"' EXIT
failures=0
pass() { printf 'PASS  %s\n' "$1"; }
fail() { printf 'FAIL  %s\n' "$1"; failures=$((failures + 1)); }

if [ -z "$provision" ]; then
	(cd "$repo" && go build -o "$work/attestation-provision" ./cmd/attestation-provision)
	provision=$work/attestation-provision
fi

# field FILE KEY...: the value at KEY... of a JSON or YAML file, empty when it is not there.
field() {
	python3 -P - "$@" <<'PY'
import json, sys, yaml
path, keys = sys.argv[1], sys.argv[2:]
with open(path) as f:
    v = json.load(f) if path.endswith(".json") else yaml.safe_load(f)
for k in keys:
    if isinstance(v, list):
        v = next((c for c in v if isinstance(c, dict) and c.get("name") == k), None)
    else:
        v = v.get(k) if isinstance(v, dict) else None
print("" if v is None or isinstance(v, (dict, list)) else v)
PY
}

# same ZONE FIELD GOT WANT: one comparison, named by zone and field. An empty side fails: a key that
# is missing, or a file field could not read (its error is not seen inside $(...)), is never a match.
same() {
	if [ -z "$3" ] || [ -z "$4" ]; then
		fail "$1: $2 is ${3:-<none>}, want ${4:-<none>} (an empty value never matches)"
	elif [ "$3" = "$4" ]; then pass "$1: $2"; else fail "$1: $2 is $3, want $4"; fi
}

# measure IMAGE DIGEST: the rootfs digest of the image, from the registry.
measure() {
	local run=()
	[ "$(id -u)" = 0 ] || run=(sudo -n)
	$docker pull -q "$1@$2" >/dev/null &&
		$docker save -o "$work/image.tar" "$1@$2" &&
		"${run[@]}" "$provision" rootfs --image-archive "$work/image.tar" --digest "$2"
}

zones=0
for config in "$root"/deployment/attestation/*.json; do
	zone=$(basename "$config" .json)
	values=$root/deployment/helm/ztd/zones/$zone.yaml
	record=$root/deployment/train/measurements/trust.facis.cloud/$zone/$component.json
	zones=$((zones + 1))
	if [ ! -f "$values" ] || [ ! -f "$record" ]; then
		fail "$zone: missing ${values#"$root"/} or ${record#"$root"/}"
		continue
	fi
	repository=$(field "$values" atlsGateway values image repository)
	digest=$(field "$values" atlsGateway values image digest)
	rootfs=$(field "$config" components "$component" rootfs_sha256)
	if [ -z "$repository" ] || [ -z "$digest" ] || [ -z "$rootfs" ]; then
		fail "$zone: no pinned $component image in ${values#"$root"/} or no rootfs_sha256 in ${config#"$root"/}"
		continue
	fi

	# The record against the zone files.
	"$provision" render --zone "$config" --out "$work/$zone" >/dev/null
	"$provision" record --zone "$config" --component "$component" --image "$repository@$digest" \
		--identity check --commit 0000000 >"$work/$zone/record.json"
	same "$zone" "record image" "$(field "$record" image)" "$repository@$digest"
	same "$zone" "record zone" "$(field "$record" zone)" "$zone"
	same "$zone" "record component" "$(field "$record" component)" "$component"
	same "$zone" "record rootfsSha256" "$(field "$record" measurement rootfsSha256)" "$rootfs"
	same "$zone" "record configSha256" "$(field "$record" measurement configSha256)" "$(field "$work/$zone/record.json" measurement configSha256)"
	same "$zone" "record value (template hash)" "$(field "$record" measurement value)" "$(field "$work/$zone/expected.json" template_hashes "$component")"

	# The rootfs digest against the pinned image.
	mock=$(printf 'facis-ztd %s %s rootfs 1' "$zone" "$component" | sha256sum | cut -d' ' -f1)
	if [ "$rootfs" = "$mock" ]; then
		listed=false
		for d in "${pinned_before_measurement[@]}"; do [ "$digest" = "$d" ] && listed=true; done
		if $listed; then
			printf 'MOCK: %s rootfs_sha256 is the declared mock value; the pinned image %s was pinned before the image was measured\n' "$zone" "$digest"
		else
			fail "$zone: rootfs_sha256 is the declared mock value, but the pinned image $digest is not one pinned before the image was measured: measure it (attestation-provision rootfs)"
		fi
	elif measured=$(measure "$repository" "$digest"); then
		same "$zone" "rootfs_sha256 (the pinned image measures $measured)" "$rootfs" "$measured"
	else
		fail "$zone: the pinned image $repository@$digest could not be measured"
	fi
done
[ "$zones" -gt 0 ] || fail "no zone in ${root}/deployment/attestation"

if [ "$failures" -gt 0 ]; then
	echo "$failures check(s) failed"
	exit 1
fi
echo "all checks passed"
