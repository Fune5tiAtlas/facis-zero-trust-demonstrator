#!/usr/bin/env bash
# Cases for check-measurement.sh on scratch copies of the zones' files (--root), with a stand-in for
# attestation-provision (--provision) whose `record` prints the zone's record and whose `render`
# writes the record's template hash: the copy as it is passes with two MOCK lines; a compared field
# missing on both sides (render's template_hashes renamed, the record without measurement.value), or
# a record that cannot be read, fails with exit 1. The values stay the mock, so nothing is pulled.
#
#   scripts/attestation-provision/check-measurement_test.sh
# Needs python3 with PyYAML.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
check=$here/check-measurement.sh
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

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

# copy NAME: a scratch --root holding the zones' three files.
copy() {
	local d=$work/$1 f
	for f in deployment/attestation/zone-*.json deployment/helm/ztd/zones/zone-*.yaml \
		deployment/train/measurements/trust.facis.cloud/zone-*/atls-gateway.json; do
		[ -e "$root/$f" ] || continue
		mkdir -p "$d/$(dirname "$f")"
		cp "$root/$f" "$d/$f"
	done
	echo "$d"
}

failures=0
# expect NAME WANT-EXIT PATTERN [VAR=VALUE...] -- ROOT: run the check, compare its exit and output.
expect() {
	local name=$1 want=$2 pattern=$3 got
	shift 3
	local env=()
	while [ "$1" != -- ]; do env+=("$1"); shift; done
	shift
	if env "${env[@]}" "$check" --root "$1" --provision "$work/provision" >"$work/log" 2>&1; then got=0; else got=$?; fi
	if [ "$got" != "$want" ]; then
		echo "FAIL  $name (exit $got, want $want)"; sed 's/^/        /' "$work/log"; failures=$((failures + 1))
	elif ! grep -qE -- "$pattern" "$work/log"; then
		echo "FAIL  $name (the output does not match /$pattern/)"; sed 's/^/        /' "$work/log"; failures=$((failures + 1))
	else
		echo "ok    $name"
	fi
}

d=$(copy as-is)
expect "the zones' files as they are pass" 0 'all checks passed' -- "$d"
[ "$(grep -c '^MOCK: ' "$work/log")" = 2 ] || { echo "FAIL  two MOCK lines"; failures=$((failures + 1)); }

d=$(copy both-empty)
python3 -P - "$d/deployment/train/measurements/trust.facis.cloud/zone-a/atls-gateway.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
del r["measurement"]["value"]
json.dump(r, open(sys.argv[1], "w"))
PY
expect "a template hash missing on both sides fails" 1 'FAIL  zone-a: record value \(template hash\) is <none>, want <none>' \
	STUB_HASHES_KEY=template_hash -- "$d"

d=$(copy unreadable)
printf '{' >"$d/deployment/train/measurements/trust.facis.cloud/zone-b/atls-gateway.json"
expect "a record that cannot be read fails" 1 'FAIL  zone-b: record configSha256 is <none>, want <none>' -- "$d"

if [ "$failures" -gt 0 ]; then
	echo "$failures case(s) failed"
	exit 1
fi
echo "all cases passed"
