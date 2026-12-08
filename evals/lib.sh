# Shared helpers of the attestation-report-acceptance checks. Sourced, never run.
# shellcheck shell=bash
REPO=$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/.." && pwd)
T=${EVAL_TMP:-$(mktemp -d)}
need() { for t in "$@"; do command -v "$t" >/dev/null 2>&1 || skip "$t is not installed"; done; }
die()  { echo "FAIL: $*"; exit 1; }
skip() { echo "UNVERIFIABLE: $*"; exit 77; }
ok()   { echo "ok: $*"; }
# log <name>: the setup's log, or UNVERIFIABLE when setup could not produce it
log()  { local f=${EVAL_LOG:-/nonexistent}/$1.log; [ -s "$f" ] || skip "setup produced no $1.log (a build or a container failed; see build_*.log)"; echo "$f"; }
# subtest_pass <log> <regexp of the name>: the Go test log says PASS for it
passed() { grep -Eq -- "--- PASS: $2( |$)" "$1" || die "$2 did not pass: $(grep -E -- "--- (FAIL|SKIP)" "$1" | head -3; tail -3 "$1")"; }
# the stand-in kubectl world of zone-record.sh
zone_world() { # zone_world <dir>: writes bin/kubectl and canned logs under <dir>
  local w=$1; mkdir -p "$w/bin" "$w/logs"
  TD_A=$(python3 -c "import yaml;print(yaml.safe_load(open('$REPO/deployment/helm/ztd/zones/zone-a.yaml'))['zone']['trustDomain'])")
  TD_B=$(python3 -c "import yaml;print(yaml.safe_load(open('$REPO/deployment/helm/ztd/zones/zone-b.yaml'))['zone']['trustDomain'])")
  BIND=$(printf 'ab%.0s' $(seq 32))
  DIG=$(printf 'cd%.0s' $(seq 32))
  cat >"$w/bin/kubectl" <<K
#!/usr/bin/env bash
echo "\$*" >>"$w/kubectl-argv.txt"
ctx=""; role=""; prev=""; verb=""
for a in "\$@"; do
  case \$prev in --context) ctx=\$a ;; esac
  case \$a in *component=egress*) role=egress ;; *component=ingress*) role=ingress ;; esac
  prev=\$a
done
args=("\$@"); i=0; while [ \$i -lt \${#args[@]} ]; do
  case \${args[\$i]} in --context|-n|--namespace|-l) i=\$((i+2)); continue ;; -*) i=\$((i+1)); continue ;; *) verb=\${args[\$i]}; break ;; esac
done
echo "\$verb" >>"$w/kubectl-verbs.txt"
case \$verb in
  get) printf '{"items":[{"status":{"containerStatuses":[{"name":"atls-gateway","imageID":"registry.example/gw@sha256:$DIG"}]}}]}\n' ;;
  logs) cat "$w/logs/\$ctx-\$role.log" 2>/dev/null ;;
  *) echo "stand-in: unexpected \$verb" >&2; exit 1 ;;
esac
K
  chmod +x "$w/bin/kubectl"
}
# est <peer-trustdomain> <binding> [trustList]: an established decision line
est() { printf '{"role":"x","decision":"established","reason":"mutual_attestation","peer":"spiffe://%s/gateway","binding":"%s","tlsVersion":772,"train":{"entryUUID":"00000000-0000-5000-8000-000000000002","trustList":"%s","expectedCount":1,"fromCache":false}}\n' "$1" "$2" "${3:-https://tspa.example/trust-list}"; }
# zone_run <dir> [VAR=unset...]: runs zone-record.sh with the stand-in first on PATH and no real kubeconfig
zone_run() {
  local w=$1; shift
  ( export PATH="$w/bin:$PATH" KUBECONFIG=/dev/null ZONE_A_CONTEXT=eval-a ZONE_B_CONTEXT=eval-b
    for u in "$@"; do unset "$u"; done
    "$REPO/scripts/verify-atls-gateway/zone-record.sh" --out "$w/out" >"$w/stdout.txt" 2>"$w/stderr.txt"; echo $? >"$w/rc" )
}
need_zone_tools() { for t in jq python3; do command -v $t >/dev/null || skip "$t missing"; done; python3 -c 'import yaml' 2>/dev/null || skip "PyYAML missing"; }
# no_ip <dir>: no token of any file in <dir> is an IPv4 or IPv6 address
no_ip() { python3 - "$1" <<'PY'
import ipaddress, os, re, sys
bad = []
for f in sorted(os.listdir(sys.argv[1])):
    s = open(os.path.join(sys.argv[1], f), errors="replace").read()
    for tok in re.findall(r"[0-9A-Fa-f:.]{2,}", s):
        tok = tok.strip(".:")
        try: ipaddress.ip_address(tok); bad.append((f, tok))
        except ValueError: pass
        for part in re.findall(r"(?:\d{1,3}\.){3}\d{1,3}", tok):
            try: ipaddress.ip_address(part); bad.append((f, part))
            except ValueError: pass
if bad: print("addresses in the record:", bad); sys.exit(1)
PY
}
