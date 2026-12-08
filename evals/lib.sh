# Shared helpers of the trust-list-read-through-channel checks. Sourced, never run.
# shellcheck shell=bash
REPO=$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/.." && pwd)
BASE_REF=fd11672e            # the commit the change is based on (not main)
CHART=$REPO/deployment/helm/connector-gateway
REC=$REPO/docs/evidences/connector-channel-trust-list-read-kind-2026-12-08
RECORD_COMMIT=392faa59       # the commit of the committed kind record's run (its README cites it)
T=${EVAL_TMP:-$(mktemp -d)}

die()  { echo "FAIL: $*"; exit 1; }
skip() { echo "UNVERIFIABLE: $*"; exit 77; }
ok()   { echo "ok: $*"; }
need() { for t in "$@"; do command -v "$t" >/dev/null 2>&1 || skip "$t is not installed"; done; }
sha()  { git -C "$REPO" cat-file -e "$1^{commit}" 2>/dev/null || skip "commit $1 is not in this clone"; }

# render <release> <namespace> <values-file>... : renders the chart under test (CHART, or CHART=dir)
render() { local rel=$1 ns=$2; shift 2; local a=(); for f in "$@"; do a+=(-f "$f"); done
  helm template "$rel" "$CHART" -n "$ns" "${a[@]}" 2>&1; }

# expect_refused <label> <regexp> <ns> <values-file>... : the render must fail and the message match
expect_refused() { local label=$1 re=$2 ns=$3; shift 3
  local out; if out=$(render x "$ns" "$@"); then die "$label: the render succeeded, expected a refusal matching /$re/"; fi
  echo "$out" | grep -Eqi "$re" || die "$label: refused, but the message does not name /$re/: $(echo "$out" | head -3)"
  ok "$label refused: $(echo "$out" | grep -i -m1 error | cut -c1-200)"; }

expect_renders() { local label=$1 ns=$2; shift 2
  local out; out=$(render x "$ns" "$@") || die "$label: the control render fails: $(echo "$out" | head -3)"
  ok "$label renders"; }

# Value overlays written by the checks themselves (never copied from the chart's fixtures).
# gw_values <channel true|false> <tunnel map body> > file
gw_values() { # zone A's zone gateway
  if [ "$1" = true ]; then
    printf 'egress:\n  channel: {enabled: true}\n  peer: {address: "", serverName: ztd-edge.zone-b.svc.cluster.local, clientTlsSecret: gw-client-tls}\n  tunnel: {%s}\n' "$2"
  else
    printf 'egress:\n  tunnel: {%s}\n' "$2"
  fi; }
# entry_values <allow true|false> <behind true|false> <service> <port> <lane selector|address|none> <tunnel true|false>
entry_values() {
  local allow=$1 behind=$2 svc=$3 port=$4 lane=$5 tun=${6:-true}
  cat <<Y
name: ztd-edge
trustDomain: kind.facis-ztd.local
egress: {enabled: false}
ingress:
  enabled: true
  tlsSecret: ztd-edge-tls
  upstream: {name: ztd-participant, port: 8080}
Y
  if [ "$behind" = true ]; then printf '  service: {type: ClusterIP}\n  behindChannel: {enabled: true}\n'
  else printf '  sourceRanges: [0.0.0.0/0]\n  behindChannel: {enabled: false}\n'; fi
  if [ "$allow" = true ]; then
    cat <<Y
  peerAllowList:
    enabled: true
    image: {digest: "sha256:0000000000000000000000000000000000000000000000000000000000000000"}
    zone: b
    tspaUrl: https://public.example/tspa-service/tspa/v1
    framework: fw.example
    issuerDid: did:web:public.example
    clientCaCert: |
      -----BEGIN CERTIFICATE-----
      MIIBplaceholder
      -----END CERTIFICATE-----
Y
    case $lane in
      selector) if [ "$tun" = true ]; then   # the tunnel's lane: the pods behind tspa-public in ztd-train, on the Service's target port
          printf '    egress:\n      - to: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: ztd-train}}, podSelector: {matchLabels: {app.kubernetes.io/name: public-entry}}}]\n        ports: [{protocol: TCP, port: %s}]\n' "$port"
        else printf '    egress:\n      - to: [{podSelector: {matchLabels: {app.kubernetes.io/name: public-entry}}}]\n        ports: [{protocol: TCP, port: 8443}]\n'; fi;;
      address)  printf '    egress:\n      - to: [{ipBlock: {cidr: 192.0.2.20/32}}]\n        ports: [{protocol: TCP, port: 443}]\n';;
    esac
  fi
  if [ "$tun" = true ]; then
    printf '  tunnel: {enabled: true, authority: "public.example:443", service: %s, namespace: ztd-train, port: %s}\n' "$svc" "$port"
  fi; }

# base_chart: the chart as of the base commit, unpacked to $T/base
base_chart() { sha "$BASE_REF"; mkdir -p "$T/base"
  git -C "$REPO" archive "$BASE_REF" deployment/helm/connector-gateway | tar -x -C "$T/base"
  echo "$T/base/deployment/helm/connector-gateway"; }

# Reads from the committed record
need_record() { [ -d "$REC" ] || die "the committed record $REC is missing"; }
# product paths the record's run exercised: unchanged between the run's commit and HEAD, except comment lines of the
# two zone files of the connector-gateway chart (checked by the diff of each and by a render before and after)
PRODUCT_PATHS=(services internal deployment/helm scripts/verify-connector-channel scripts/ci)
product_unchanged() { sha "$RECORD_COMMIT"; need helm
  grep -q "$RECORD_COMMIT" "$REC/README.md" || die "the record's README does not cite the run's commit $RECORD_COMMIT"
  local d f c w zf=deployment/helm/connector-gateway/zones
  d=$(git -C "$REPO" diff --name-only "$RECORD_COMMIT" HEAD -- "${PRODUCT_PATHS[@]}" ':!*.md' | grep -v -e "^$zf/zone-a.ztd-edge.yaml\$" -e "^$zf/zone-b.ztd-edge.yaml\$")
  if [ -n "$d" ]; then echo "product files changed since the record's commit $RECORD_COMMIT:"; echo "$d"; return 1; fi
  for f in zone-a zone-b; do
    # every changed line of the file is a comment line or a blank line
    if git -C "$REPO" diff -U0 "$RECORD_COMMIT" HEAD -- "$zf/$f.ztd-edge.yaml" | grep -E '^[+-]' | grep -vE '^(\+\+\+|---)' | grep -vE '^[+-][[:space:]]*(#.*)?$' | grep -q .; then
      echo "$f.ztd-edge.yaml: a changed line is not a comment"; return 1; fi
  done
  # and the render of each file is the same before and after
  mkdir -p "$T/rec-old"; git -C "$REPO" archive "$RECORD_COMMIT" deployment/helm/connector-gateway | tar -x -C "$T/rec-old"
  local ca="$T/zone-render-ca.pem"
  printf -- '-----BEGIN CERTIFICATE-----\nMIIBplaceholder\n-----END CERTIFICATE-----\n' >"$ca"
  printf 'name: ztd-edge\ntrustDomain: zone-b.trust.facis.cloud\negress: {enabled: false}\ningress:\n  enabled: true\n  tlsSecret: ztd-edge-tls\n  service: {type: ClusterIP}\n  upstream: {name: ztd-participant, port: 8085}\n  behindChannel: {enabled: true}\n  peerAllowList:\n    egress:\n      - to: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: ztd-train}}, podSelector: {matchLabels: {app: x}}}]\n        ports: [{protocol: TCP, port: 8080}]\n' >"$T/zone-b-base.yaml"
  : >"$T/zone-a-base.yaml"
  for f in zone-a zone-b; do
    for w in old new; do
      if [ $w = old ]; then c="$T/rec-old/deployment/helm/connector-gateway"; else c="$CHART"; fi
      helm template x "$c" -n ztd-x -f "$T/$f-base.yaml" -f "$c/zones/$f.ztd-edge.yaml" --set ingress.tunnel.port=8080 \
        --set ingress.peerAllowList.image.digest=sha256:0000000000000000000000000000000000000000000000000000000000000000 \
        --set-file ingress.peerAllowList.clientCaCert="$ca" >"$T/$f-$w.out" 2>&1 || { echo "cannot render $f ($w): $(head -2 "$T/$f-$w.out")"; return 1; }
    done
    [ -s "$T/$f-new.out" ] && cmp -s "$T/$f-old.out" "$T/$f-new.out" || { echo "$f.ztd-edge.yaml renders differently at HEAD"; return 1; }
  done
  ok "no product file changed between the record's commit $RECORD_COMMIT and HEAD (documents aside); the two zone files differ in comment lines only and render identically"; }

# --- the committed kind record ("from the committed record, not re-run") ---
# record_pass <direction dir> <check name>: verdict.txt holds a PASS line for it, and the proof script names the check
record_pass() { local dir=$1 name=$2
  grep -q "^PASS  $name:" "$REC/$dir/verdict.txt" || die "no PASS line '$name' in $REC/$dir/verdict.txt"
  grep -q "$name" "$REPO/scripts/verify-connector-channel/verify.sh" || die "the proof script does not contain a check named $name"
  ok "committed record $dir/verdict.txt has PASS '$name'; the proof script contains the check (from the committed record, not re-run)"; }
# calls_line <name> [nth]: the record's detail line of the check (b-a/calls.txt)
calls_line() { grep "^$1:" "$REC/b-a/calls.txt" | sed -n "${2:-1}p"; }

# osc_section: the runbook's B -> A section (docs/environments/osc.md), on stdout
osc_section() { python3 - "$REPO/docs/environments/osc.md" <<'PY'
import sys
t = open(sys.argv[1]).read()
a = t.index("### B → A on the zones"); b = t.index("\n## Teardown", a)
print(t[a:b])
PY
}

# --- throwaway PKI (profiles of docs/channel-certificates.md), created at run time in $T/pki only ---
# mkca <dir> <CN> [permitted URI suffix]
mkca() { local d=$1 cn=$2 nc=${3:-}; mkdir -p "$d"
  local ext=(-addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign")
  [ -n "$nc" ] && ext+=(-addext "nameConstraints=critical,permitted;URI:$nc")
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -sha384 -nodes -days 365 \
    -keyout "$d/ca.key" -out "$d/ca.crt" -subj "/CN=$cn" "${ext[@]}" >/dev/null 2>&1 || return 1; }
# mkleaf <ca dir> <name> <extendedKeyUsage list> <subjectAltName>
mkleaf() { local ca=$1 n=$2 eku=$3 san=$4
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$ca/$n.key" -out "$ca/$n.csr" -subj "/CN=$n" >/dev/null 2>&1 || return 1
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=%s\nsubjectAltName=%s\n' "$eku" "$san" >"$ca/$n.ext"
  openssl x509 -req -in "$ca/$n.csr" -CA "$ca/ca.crt" -CAkey "$ca/ca.key" -CAcreateserial -days 360 -sha384 -extfile "$ca/$n.ext" -out "$ca/$n.crt" >/dev/null 2>&1; }
# pki: the entry CA, the attested-gateway CA and a third (old) CA, with the leaves the page lists
pki() { command -v openssl >/dev/null || skip "openssl is not installed"
  mkca "$T/pki/entry" "FACIS ZTD entry CA" && mkca "$T/pki/atls" "FACIS ZTD attested-gateway CA" .trust.facis.cloud && mkca "$T/pki/old" "old CA" || die "cannot create the throwaway CAs"
  mkleaf "$T/pki/entry" entry-b serverAuth "DNS:ztd-edge.ztd-m3-b.svc.cluster.local" &&
  mkleaf "$T/pki/entry" entry-a serverAuth "DNS:ztd-edge.ztd-data.svc.cluster.local" &&
  mkleaf "$T/pki/entry" gw-a clientAuth "URI:did:web:connector-a.trust.facis.cloud" &&
  mkleaf "$T/pki/entry" gw-b clientAuth "URI:did:web:connector-b.trust.facis.cloud" &&
  mkleaf "$T/pki/atls" atls-a serverAuth,clientAuth "URI:spiffe://zone-a.trust.facis.cloud/gateway" &&
  mkleaf "$T/pki/atls" atls-b serverAuth,clientAuth "URI:spiffe://zone-b.trust.facis.cloud/gateway" &&
  mkleaf "$T/pki/old" old-entry serverAuth "DNS:ztd-edge.ztd-m3-b.svc.cluster.local" &&
  mkleaf "$T/pki/old" old-atls serverAuth,clientAuth "URI:spiffe://zone-a.trust.facis.cloud/gateway" || die "cannot create the throwaway leaves"
  pki_lifetimes; }
# pki_lifetimes: the profile of docs/channel-certificates.md: each CA valid 1 year, no leaf ends after its CA
pki_lifetimes() { local ca l c e
  for ca in entry atls old; do
    c=$(date -u -d "$(openssl x509 -in "$T/pki/$ca/ca.crt" -noout -enddate | cut -d= -f2)" +%s)
    [ "$((c - $(date -u +%s)))" -le 31622400 ] || die "the $ca CA is valid for more than 1 year"
    for l in "$T/pki/$ca"/*.crt; do [ "$l" = "$T/pki/$ca/ca.crt" ] && continue
      e=$(date -u -d "$(openssl x509 -in "$l" -noout -enddate | cut -d= -f2)" +%s)
      [ "$e" -le "$c" ] || die "the leaf $(basename "$l") ends after its CA"; done
  done; }
# vrf <ca dir> <leaf dir> <leaf name> <purpose...>: 0 when the leaf verifies against that CA for the purposes
vrf() { local ca=$1 ld=$2 n=$3 p; shift 3
  for p in "$@"; do openssl verify -x509_strict -CAfile "$ca/ca.crt" -purpose "$p" "$ld/$n.crt" >/dev/null 2>&1 || return 1; done; }

# --- the reader ---
EVALS=$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")
harness() { python3 "$EVALS/reader_harness.py" "$1"; }
# gotest_pass <Test>...: the setup's run of the reader's unit tests (the applier's own tests, run unchanged:
# supplementary evidence beside the black-box and record checks) reports each as passed
gotest_pass() { [ -n "${GOTEST_LOG:-}" ] && [ -s "$GOTEST_LOG" ] || skip "the reader's unit tests could not be run (no Go and no Docker)"
  local t; for t in "$@"; do grep -q -- "^--- PASS: $t " "$GOTEST_LOG" || { grep -- "$t" "$GOTEST_LOG" | head -5; die "unit test $t did not pass (see the log of the setup)"; }
    ok "unit test $t passed (supplementary: the applier's test, run unchanged)"; done; }
