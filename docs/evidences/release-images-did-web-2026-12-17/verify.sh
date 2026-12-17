#!/usr/bin/env bash
# Verifies a release's images with the public key its trust anchor's DID resolves to, and with no key
# from this repository. It starts from the DID alone:
#
#   resolve   the DID's document, at the URL a did:web resolver reads, over HTTPS, without redirects;
#             it must be that DID's document
#   key       the document's assertion keys, each turned into PEM. Only EC P-256 is taken, the profile
#             of internal/cosignverify. cmd/didweb, given the PEM back, must write the same document
#             byte for byte, so nothing was lost or changed on the way
#   manifest  the release manifest's signature verifies under that key, and the signed manifest names
#             the DID as its trust anchor and the document's sha256 as its did.json
#   images    every image the signed manifest lists, by digest, passes cmd/imageverify with that key:
#             signature, SBOM, mock attestation, linux/amd64
#   control   the same images with a key made for the run are all refused as ADM-UNSIGNED
#
#   verify.sh <did:web:...> <release-manifest.json> <release-manifest.json.sig> <out dir>
#
# Run from the repository's root. Needs bash 4 or later, curl, jq, openssl, xxd and go; registry
# credentials are not used. Stops at the first stage that fails, with exit status 1; 64 for a bad
# argument or an out dir that holds an earlier run, so that a failed run never leaves another run's
# files beside its verdict.
set -euo pipefail
[ $# -eq 4 ] || { echo "usage: $0 <did:web:...> <release-manifest.json> <release-manifest.json.sig> <out dir>" >&2; exit 64; }
did=$1 manifest=$2 signature=$3 out=$4
[ -f cmd/imageverify/main.go ] || { echo "run it from the repository's root" >&2; exit 64; }
for tool in curl jq openssl xxd go; do command -v "$tool" >/dev/null || { echo "missing tool: $tool" >&2; exit 64; }; done
[ -s "$manifest" ] && [ -s "$signature" ] || { echo "no manifest or no signature" >&2; exit 64; }
[[ $did =~ ^did:web:[a-z0-9.-]+(:[A-Za-z0-9_-][A-Za-z0-9._-]*)*$ ]] || { echo "not a did:web this script reads: $did" >&2; exit 64; }
[ ! -e "$out/verdict.txt" ] || { echo "$out holds an earlier run: name a new directory" >&2; exit 64; }
mkdir -p "$out"
: >"$out/verdict.txt"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
pass() { echo "PASS  $1" | tee -a "$out/verdict.txt"; }
stop() { echo "FAIL  $1" | tee -a "$out/verdict.txt"; exit 1; }
sha() { openssl dgst -sha256 -r "$1" | cut -d' ' -f1; }
started=$(date -u +%FT%TZ)

# resolve
location=${did#did:web:}
location=${location//://}
case $location in */*) url="https://$location/did.json" ;; *) url="https://$location/.well-known/did.json" ;; esac
code=$(curl -sS --max-time 20 --proto '=https' -o "$out/served.json" -w '%{http_code}' "$url") || stop "resolve: $url did not answer"
[ "$code" = 200 ] || stop "resolve: $url answers $code"
jq -e --arg did "$did" '.id == $did' "$out/served.json" >/dev/null 2>&1 || stop "resolve: the document at $url is not the one of $did"
pass "resolve: $did resolves at $url ($(wc -c <"$out/served.json" | tr -d ' ') bytes, sha256 $(sha "$out/served.json"))"

# key
hex() { # <base64url> -> hex
  local s=${1//-/+}
  s=${s//_//}
  while [ $((${#s} % 4)) -ne 0 ]; do s+='='; done
  printf '%s' "$s" | openssl base64 -d -A | xxd -p -c 256
}
jq -r --arg did "$did" '.assertionMethod as $use | .verificationMethod[]
  | select(.id as $id | $use | index($id))
  | [.type, .controller, .publicKeyJwk.kty, .publicKeyJwk.crv, .publicKeyJwk.x, (.publicKeyJwk.y // "-")] | @tsv' \
  "$out/served.json" >"$work/keys.tsv" || stop "key: the document's keys could not be read"
[ -s "$work/keys.tsv" ] || stop "key: the document has no assertion key"
: >"$out/resolved-key.pub"
args=() n=0
while IFS=$'\t' read -r type controller kty crv x y; do
  [ "$type" = JsonWebKey2020 ] && [ "$controller" = "$did" ] || stop "key: a $type of $controller is not a key of $did"
  [ "$kty/$crv" = EC/P-256 ] || stop "key: the document's key is $kty $crv, not the EC P-256 an image signature is verified with"
  point="$(hex "$x")$(hex "$y")"
  [ ${#point} -eq 128 ] || stop "key: the key's point is not 64 bytes"
  n=$((n + 1))
  # SubjectPublicKeyInfo for id-ecPublicKey on prime256v1, uncompressed point; openssl refuses a
  # point that is not on the curve.
  printf '%s' "3059301306072a8648ce3d020106082a8648ce3d03010703420004$point" | xxd -r -p \
    | openssl pkey -pubin -inform DER -pubout >"$work/$n.pub" 2>/dev/null || stop "key: not a point of P-256"
  cat "$work/$n.pub" >>"$out/resolved-key.pub"
  args+=(-key "$work/$n.pub")
done <"$work/keys.tsv"
go run ./cmd/didweb -did "$location" "${args[@]}" >"$work/again.json" 2>/dev/null || stop "key: cmd/didweb does not take the key back"
cmp -s "$work/again.json" "$out/served.json" || stop "key: cmd/didweb writes another document for the key read"
pass "key: $n EC P-256 assertion key read from the document; cmd/didweb writes the same document back, byte for byte"

# manifest: one of the resolved keys must verify it
openssl base64 -d -A <"$signature" >"$work/manifest.der"
signed=false
for k in $(seq 1 "$n"); do
  if openssl dgst -sha256 -verify "$work/$k.pub" -signature "$work/manifest.der" "$manifest" >/dev/null 2>&1; then signed=true; fi
done
[ "$signed" = true ] || stop "manifest: its signature does not verify under the resolved key"
jq -e --arg did "$did" --arg sha "$(sha "$out/served.json")" \
  '.trustAnchor == $did and ([.assets[] | select(.name == "did.json") | .sha256] == [$sha])' "$manifest" >/dev/null \
  || stop "manifest: it names another trust anchor or another did.json"
pass "manifest: the signature of $(jq -r .tag "$manifest") verifies under the resolved key, and the manifest names this DID and this document"

# images
jq -r '.images[] | .repository + "@" + .digest' "$manifest" >"$work/images"
total=$(wc -l <"$work/images" | tr -d ' ')
[ "$total" -gt 0 ] || stop "images: the manifest lists none"
prefix=$(sed 's|/[^/]*$||' "$work/images" | sort -u)
[ "$(wc -l <<<"$prefix" | tr -d ' ')" = 1 ] || stop "images: they are not all under one repository"
go build -o "$work/imageverify" ./cmd/imageverify
# Fewer arguments than any system's limit; the list holds no space.
mapfile -t images <"$work/images"
"$work/imageverify" -key "$out/resolved-key.pub" -repository "$prefix" "${images[@]}" >"$out/images.txt" || true
ok=$(grep -c '^verified  ' "$out/images.txt" || true)
[ "$ok" = "$total" ] || stop "images: $ok of $total verify with the resolved key"
pass "images: $ok of $total verify with the resolved key (signature, SBOM, mock attestation, linux/amd64)"

# control: the private half is never written
openssl ecparam -name prime256v1 -genkey -noout 2>/dev/null | openssl pkey -pubout >"$work/other.pub" 2>/dev/null
"$work/imageverify" -key "$work/other.pub" -repository "$prefix" "${images[@]}" >"$out/control-other-key.txt" || true
refused=$(grep -c '^REFUSED .*: ADM-UNSIGNED: ' "$out/control-other-key.txt" || true)
[ "$refused" = "$total" ] || stop "control: $refused of $total are refused as unsigned with another key"
pass "control: $refused of $total are refused as ADM-UNSIGNED with a key made for the run"

jq -n --arg did "$did" --arg url "$url" --arg tag "$(jq -r .tag "$manifest")" --arg manifest "$(sha "$manifest")" \
  --arg commit "$(git rev-parse HEAD)" --arg started "$started" --arg finished "$(date -u +%FT%TZ)" \
  --arg go "$(go env GOVERSION)" --arg openssl "$(openssl version | cut -d' ' -f1-2)" --argjson images "$total" \
  '{did: $did, url: $url, release: $tag, manifestSha256: $manifest, images: $images, commit: $commit,
    startedAt: $started, finishedAt: $finished, go: $go, openssl: $openssl, registryCredentials: false}' >"$out/environment.json"
