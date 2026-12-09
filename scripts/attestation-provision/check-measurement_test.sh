#!/usr/bin/env bash
# Cases for check-measurement.sh on zones' files the test writes itself (--root), with a stand-in for
# attestation-provision (--provision) whose `record` prints the zone's record and whose `render`
# writes the record's template hash. The check runs as a copy whose list of digests pinned before
# measurement holds only the test's own digest, so the cases depend neither on the repository's
# zone files nor on that list (emptied when the first measured image is pinned). Two zones on the
# mock with that digest pass with two MOCK lines; a mock with another digest, a compared field
# missing on both sides (render's template_hashes renamed, the record without measurement.value),
# or a record that cannot be read, fails with exit 1. The values stay the mock and DOCKER is
# `false`, so nothing is pulled; in the last case a measured value meets a stand-in docker whose pull
# fails, and its standard error must reach the log and the record (--out), labelled by zone and
# stage.
#
#   scripts/attestation-provision/check-measurement_test.sh
# Needs python3 with PyYAML.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

sha() { printf '%s' "$1" | sha256sum | cut -d' ' -f1; }
listed=sha256:$(sha listed)
unlisted=sha256:$(sha unlisted)

# The check, with its list replaced by the test's digest.
check=$work/check-measurement.sh
python3 -P - "$here/check-measurement.sh" "$check" "$listed" <<'PY'
import re, sys
src, dst, digest = sys.argv[1:]
text, n = re.subn(r"^pinned_before_measurement=\([^)]*\)", "pinned_before_measurement=(%s)" % digest,
                  open(src).read(), flags=re.M)
if n != 1:
    sys.exit("check-measurement.sh: no pinned_before_measurement=(...) list to replace")
open(dst, "w").write(text)
PY
chmod +x "$check"

# The stand-in. STUB_HASHES_KEY names the key render writes the template hashes under.
cat >"$work/provision" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
cmd=$1; shift
zone="" out=""
while [ $# -gt 0 ]; do
	case $1 in --zone) zone=$2; shift 2 ;; --out) out=$2; shift 2 ;; *) shift 2 ;; esac
done
base=$(cd "$(dirname "$zone")/../.." && pwd)
record=$base/deployment/train/measurements/trust.facis.cloud/$(basename "$zone" .json)/atls-gateway.json
case $cmd in
render)
	mkdir -p "$out"
	python3 -P - "$record" "${STUB_HASHES_KEY:-template_hashes}" >"$out/expected.json" <<'PY'
import json, sys
try:
    value = json.load(open(sys.argv[1]))["measurement"]["value"]
except (KeyError, ValueError):
    value = None
print(json.dumps({sys.argv[2]: {"atls-gateway": value} if value else {}}))
PY
	;;
record) cat "$record" ;;
esac
SH
chmod +x "$work/provision"

# zones NAME [DIGEST]: a --root with two zones on the mock value, pinning DIGEST (default: listed).
zones() {
	local d=$work/$1 digest=${2:-$listed} zone mock records
	for zone in zone-a zone-b; do
		mock=$(sha "facis-ztd $zone atls-gateway rootfs 1")
		records=$d/deployment/train/measurements/trust.facis.cloud/$zone
		mkdir -p "$d/deployment/attestation" "$d/deployment/helm/ztd/zones" "$records"
		printf '{"zone": "%s", "components": [{"name": "atls-gateway", "rootfs_sha256": "%s"}]}\n' \
			"$zone" "$mock" >"$d/deployment/attestation/$zone.json"
		printf 'atlsGateway:\n  values:\n    image:\n      repository: registry.invalid/atls-gateway\n      digest: "%s"\n' \
			"$digest" >"$d/deployment/helm/ztd/zones/$zone.yaml"
		printf '{"component": "atls-gateway", "zone": "%s", "image": "registry.invalid/atls-gateway@%s", "measurement": {"type": "TEEM-sha256", "value": "%s", "configSha256": "%s", "rootfsSha256": "%s"}}\n' \
			"$zone" "$digest" "$(sha "value $zone")" "$(sha "config $zone")" "$mock" >"$records/atls-gateway.json"
	done
	echo "$d"
}

failures=0
# expect NAME WANT-EXIT PATTERN [VAR=VALUE...] -- ROOT [ARG...]: run the check (with ARG...), compare
# its exit and output.
expect() {
	local name=$1 want=$2 pattern=$3 got
	shift 3
	local env=()
	while [ "$1" != -- ]; do env+=("$1"); shift; done
	shift
	if env DOCKER=false "${env[@]}" "$check" --root "$1" --provision "$work/provision" "${@:2}" >"$work/log" 2>&1; then got=0; else got=$?; fi
	if [ "$got" != "$want" ]; then
		echo "FAIL  $name (exit $got, want $want)"; sed 's/^/        /' "$work/log"; failures=$((failures + 1))
	elif ! grep -qE -- "$pattern" "$work/log"; then
		echo "FAIL  $name (the output does not match /$pattern/)"; sed 's/^/        /' "$work/log"; failures=$((failures + 1))
	else
		echo "ok    $name"
	fi
}

d=$(zones listed)
expect "two zones on the mock with a listed digest pass" 0 'all checks passed' -- "$d"
[ "$(grep -c '^MOCK: ' "$work/log")" = 2 ] || { echo "FAIL  two MOCK lines"; failures=$((failures + 1)); }

d=$(zones unlisted "$unlisted")
expect "the mock with a digest not listed fails" 1 'FAIL  zone-a: rootfs_sha256 is the declared mock value' -- "$d"

d=$(zones both-empty)
python3 -P - "$d/deployment/train/measurements/trust.facis.cloud/zone-a/atls-gateway.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
del r["measurement"]["value"]
json.dump(r, open(sys.argv[1], "w"))
PY
expect "a template hash missing on both sides fails" 1 'FAIL  zone-a: record value \(template hash\) is <none>, want <none>' \
	STUB_HASHES_KEY=template_hash -- "$d"

d=$(zones unreadable)
printf '{' >"$d/deployment/train/measurements/trust.facis.cloud/zone-b/atls-gateway.json"
expect "a record that cannot be read fails" 1 'FAIL  zone-b: record configSha256 is <none>, want <none>' -- "$d"

# A measured value (not the mock) with a docker whose pull fails: the pull's standard error reaches
# the log and the record, labelled with the zone and the stage, and the check fails.
d=$(zones measured)
python3 -P - "$d" "$(sha measured)" <<'PY'
import json, sys
root, value = sys.argv[1:]
for zone in ("zone-a", "zone-b"):
    for path, keys in ((f"{root}/deployment/attestation/{zone}.json", None),
                       (f"{root}/deployment/train/measurements/trust.facis.cloud/{zone}/atls-gateway.json", "measurement")):
        doc = json.load(open(path))
        if keys:
            doc[keys]["rootfsSha256"] = value
        else:
            doc["components"][0]["rootfs_sha256"] = value
        json.dump(doc, open(path, "w"))
PY
cat >"$work/docker" <<'SH'
#!/usr/bin/env bash
case $1 in
pull) echo "stub pull: denied for $3" >&2; echo "stub pull stdout"; exit 3 ;;
version) echo "stub-client, stub-server" ;;
info) echo "stub-driver" ;;
*) exit 1 ;;
esac
SH
chmod +x "$work/docker"
expect "a failing pull's standard error reaches the log, labelled" 1 \
	"^zone-a pull: stub pull: denied for registry.invalid/atls-gateway@$listed\$" \
	DOCKER="$work/docker" -- "$d" --out "$work/record"
if ! { grep -q '^zone-a pull: exit status 3$' "$work/log" &&
	grep -q '^zone-a pull (stdout): stub pull stdout$' "$work/log"; }; then
	echo "FAIL  the failing pull's exit status and standard output are in the log"; failures=$((failures + 1))
fi
if ! { grep -q "^zone-b pull: stub pull: denied for" "$work/record/check-measurement.log" &&
	grep -q '^FAIL  zone-b: the pinned image' "$work/record/check-measurement.log" &&
	grep -q '^stub pull: denied for' "$work/record/zone-a/pull.stderr"; }; then
	echo "FAIL  the failing pull's standard error is in the record"; failures=$((failures + 1))
fi

if [ "$failures" -gt 0 ]; then
	echo "$failures case(s) failed"
	exit 1
fi
echo "all cases passed"
