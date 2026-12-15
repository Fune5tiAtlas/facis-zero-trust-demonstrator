#!/usr/bin/env bash
# The masking of the ambient proof's record (mask.sh): every address of the cluster becomes a
# documentation address before the record is written, the same address always the same one, in every
# shape ztunnel and kubectl print it (address:port, a trailing full stop, IPv4-mapped IPv6, leading
# zeros); the kept addresses stay; and the guard refuses a record that still holds one.
#
#   scripts/verify-ambient-mesh/mask_test.sh
#
# Needs python3. Exit status: the number of failed cases.
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# shellcheck source=mask.sh
. "$here/mask.sh"
failures=0
pass() { echo "PASS  $1"; }
fail() { echo "FAIL  $1"; failures=$((failures + 1)); }

masked() { # masked <case> <input> <want>: mask turns <input> into <want>
  local got
  got=$(printf '%s' "$2" | mask)
  if [ "$got" = "$3" ]; then pass "$1"; else fail "$1: got '$got', want '$3'"; fi
}
refused() { # refused <case> <text>: the guard refuses a record holding <text>
  printf '%s\n' "$2" >"$work/record"
  if unmasked "$work/record" >/dev/null; then fail "$1: the guard let it through"; else pass "$1"; fi
}
accepted() { # accepted <case> <text>: the guard accepts a record holding <text>
  printf '%s\n' "$2" >"$work/record"
  if unmasked "$work/record" >/dev/null; then pass "$1"; else fail "$1: refused ($(unmasked "$work/record"))"; fi
}

rm -f "$work/addresses"
masked "a ztunnel access line: each address with its port, numbered by first appearance" \
  'src.addr=10.9.8.5:43612 dst.addr=10.9.8.6:15008 dst.hbone_addr=10.9.8.6:8080' \
  'src.addr=203.0.113.1:43612 dst.addr=203.0.113.2:15008 dst.hbone_addr=203.0.113.2:8080'
masked "the same address later in the run keeps its replacement" 'again 10.9.8.5' 'again 203.0.113.1'
masked "an address before a full stop" 'the pod 10.9.8.7.' 'the pod 203.0.113.3.'
masked "an IPv4-mapped IPv6 address" '[::ffff:10.9.8.7]:80' '[::ffff:203.0.113.3]:80'
masked "an address with leading zeros" 'to 010.001.002.003' 'to 203.0.113.4'
masked "the kept addresses: documentation ranges, 0.0.0.0, the loopback, 169.254.7.127" \
  '192.0.2.10 198.51.100.0/24 203.0.113.9:80 0.0.0.0/0 127.0.0.1 169.254.7.127/32' \
  '192.0.2.10 198.51.100.0/24 203.0.113.9:80 0.0.0.0/0 127.0.0.1 169.254.7.127/32'
masked "versions and timestamps are not addresses" 'v1.35.6 1.31.4 15:55:34.967341Z' 'v1.35.6 1.31.4 15:55:34.967341Z'
masked "the live ztunnel pod's name" 'pod/ztunnel-ab12c patched' 'pod/ztunnel-xxxxx patched'

refused "the guard: an address with its port" 'src.addr=10.9.8.5:43612'
refused "the guard: an address before a full stop" 'to 10.9.8.4.'
refused "the guard: an IPv4-mapped IPv6 address" '[::ffff:10.9.8.3]:80'
refused "the guard: leading zeros" 'to 010.1.2.3'
refused "the guard: an IPv6 address outside 2001:db8::/32" '[fd00::5]:8080'
refused "the guard: an IPv6 address before a full stop" 'to fd00:10::5.'
accepted "the guard: a masked record" \
  'src.addr=203.0.113.1:43612 192.0.2.10. 169.254.7.127/32 0.0.0.0/0 [2001:db8::1]:80 v1.35.6 15:55:34Z'
accepted "the guard: the committed record" "$(cat "$here/../../docs/evidences/ambient-mesh-demonstrator/2026-11-23.md")"

# Every read of ztunnel's log in verify.sh goes through mask before its line is cut: a cut inside an
# address ("dst.addr=100.10") would leave part of it that neither mask nor the guard recognises.
line="$(printf 'x%.0s' $(seq 1 384)) dst.addr=10.9.8.7:15008"
cut=$(printf '%s' "$line" | mask); cut=${cut:0:400}
case "$cut" in *dst.addr=10.9*) fail "a line masked before its cut: got '${cut:380}'" ;;
  *) pass "a line masked before its cut keeps no part of the address" ;; esac
unread=$(python3 - "$here/verify.sh" <<'PY'
import re, sys
src = open(sys.argv[1]).read()
body = re.search(r"\nztunnel_line\(\) \{\n(.*?)\n\}\n", src, re.S)
for m in re.finditer(r"\$\(k -n \"\$MESH_NS\" logs -l app=ztunnel(.*?)\)\n", src, re.S):
    inside = body and body.start() <= m.start() < body.end()
    if inside and re.search(r"printf '%s' \"\$line\" \| mask", body.group(1)):
        continue
    if not m.group(1).rstrip().endswith("| mask"):
        print(src[:m.start()].count("\n") + 1)
PY
)
if [ -z "$unread" ]; then pass "verify.sh masks every read of ztunnel's log before cutting it"
else fail "verify.sh reads ztunnel's log without mask at line(s) $unread"; fi

if [ "$failures" -ne 0 ]; then echo "$failures case(s) failed"; else echo "every case passed"; fi
exit "$failures"
