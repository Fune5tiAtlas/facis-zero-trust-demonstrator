# shellcheck shell=bash
# Sourced by verify.sh (and mask_test.sh): the cluster's addresses never reach the proof's record.
# mask needs $work (or MASK_MAP, the file of the run's address map); both need python3.
# mask: stdin to stdout with the cluster's addresses and live ztunnel pod names replaced, one map per run
# (${MASK_MAP:-$work/addresses}), so the same address is always the same documentation address (RFC 5737,
# 203.0.113.N, numbered by first appearance) and a record never holds an address of the cluster. Kept
# as they are: the documentation ranges, 0.0.0.0, the loopback and 169.254.7.127 (Istio's fixed
# address for the kubelet's probes, the same on every cluster). Run on a log line before it is cut, so
# that a cut never leaves part of an address behind.
mask() {
  python3 -c '
import ipaddress, json, os, re, sys
path = sys.argv[1]
seen = json.load(open(path)) if os.path.exists(path) else {}
KEEP = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
        "0.0.0.0/32", "127.0.0.0/8", "169.254.7.127/32")]
def v4(m):
    a = m.group(0)
    try:
        ip = ipaddress.ip_address(a)
    except ValueError:
        ip = None  # leading zeros or an octet over 255: never kept
    if ip is not None and any(ip in n for n in KEEP):
        return a
    if a not in seen:
        seen[a] = "203.0.113.%d" % (len(seen) + 1)
    return seen[a]
text = sys.stdin.read()
text = re.sub(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?!\.?\d)", v4, text)
text = re.sub(r"\bztunnel-[a-z0-9]{5}\b", "ztunnel-xxxxx", text)
json.dump(seen, open(path, "w"))
sys.stdout.write(text)
' "${MASK_MAP:-$work/addresses}"
}
# unmasked: non-zero, naming them, when the record holds an IPv4 address outside the kept ranges or an
# IPv6 address outside 2001:db8::/32 (fail closed: such a record is never written to the repository).
unmasked() {
  python3 -c '
import ipaddress, re, sys
KEEP = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
        "0.0.0.0/32", "127.0.0.0/8", "169.254.7.127/32", "2001:db8::/32", "::1/128")]
bad = set()
text = open(sys.argv[1]).read()
found = re.findall(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?!\.?\d)", text)
found += re.findall(r"(?<![\w.:])[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}(?![\w:]|\.\w)", text)
for t in found:
    try:
        ip = ipaddress.ip_address(t)
    except ValueError:
        if "." in t:
            bad.add(t)  # a four-part dotted number that is no clean address: refused, never kept
        continue
    if not any(ip in n for n in KEEP if n.version == ip.version):
        bad.add(t)
if bad:
    print(" ".join(sorted(bad)))
    sys.exit(1)
' "$1"
}
