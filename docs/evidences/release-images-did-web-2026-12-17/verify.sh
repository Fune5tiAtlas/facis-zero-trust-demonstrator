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
#   control   the key is what decides. Each image's signature and the payload it signs are read from the
#             registry once; on those same bytes openssl accepts the resolved key and refuses a key
#             made for the run. A signature or a payload that is not there stops the run: it is never
#             taken for a refusal. signatures.jsonl keeps the bytes and both answers, image by image.
#             cmd/imageverify is then given the other key too, and must answer ADM-UNSIGNED for every
#             image: alone that code would also fit a missing signature, which the first half rules out
#
#   verify.sh <did:web:...> <release-manifest.json> <release-manifest.json.sig> <out dir>
#
# Run from the repository's root, on a clean tree, so that the commit recorded is the code that ran.
# Needs bash 4 or later, curl, git, go, jq, openssl and xxd; registry credentials and ~/.curlrc are not
# used. A run that does not reach its end leaves a FAIL line, and exit status 1 from a stage; 64 is a
# bad argument, a tree with changes or an out dir that is not empty, with nothing written.
set -euo pipefail
[ $# -eq 4 ] || { echo "usage: $0 <did:web:...> <release-manifest.json> <release-manifest.json.sig> <out dir>" >&2; exit 64; }
[ "${BASH_VERSINFO[0]}" -ge 4 ] || { echo "bash 4 or later is needed, this is $BASH_VERSION" >&2; exit 64; }
did=$1 manifest=$2 signature=$3 out=$4
[ -f cmd/imageverify/main.go ] || { echo "run it from the repository's root" >&2; exit 64; }
for tool in curl git go jq openssl xxd; do command -v "$tool" >/dev/null || { echo "missing tool: $tool" >&2; exit 64; }; done
[ -s "$manifest" ] && [ -s "$signature" ] || { echo "no manifest or no signature" >&2; exit 64; }
[[ $did =~ ^did:web:[a-z0-9.-]+(:[A-Za-z0-9_-][A-Za-z0-9._-]*)*$ ]] || { echo "not a did:web this script reads: $did" >&2; exit 64; }
[ ! -e "$out" ] || [ -z "$(ls -A "$out")" ] || { echo "$out is not empty: name a new directory" >&2; exit 64; }
if ! commit=$(git rev-parse --verify HEAD) || ! changes=$(git status --porcelain); then echo "git cannot say which commit this is" >&2; exit 64; fi
[ -z "$changes" ] || { echo "the tree has changes: the commit recorded would not be the code that ran" >&2; exit 64; }
mkdir -p "$out"
: >"$out/verdict.txt"
work=$(mktemp -d)
ended=false
finish() {
  [ "$ended" = true ] || echo "FAIL  the run ended before its last stage" | tee -a "$out/verdict.txt"
  rm -rf "$work"
}
trap finish EXIT
pass() { echo "PASS  $1" | tee -a "$out/verdict.txt"; }
# What a message quotes may come from the network: printable characters only.
stop() { printf 'FAIL  %s\n' "$1" | LC_ALL=C tr -cd '\n[:print:]' | tee -a "$out/verdict.txt"; ended=true; exit 1; }
sha() { openssl dgst -sha256 -r "$1" | cut -d' ' -f1; }
started=$(date -u +%FT%TZ)

# resolve
location=${did#did:web:}
location=${location//://}
case $location in */*) url="https://$location/did.json" ;; *) url="https://$location/.well-known/did.json" ;; esac
code=$(curl -q -sS --max-time 20 --proto '=https' -o "$out/served.json" -w '%{http_code}' "$url") || stop "resolve: $url did not answer"
[ "$code" = 200 ] || stop "resolve: $url answers $code"
jq -es --arg did "$did" 'length == 1 and .[0].id == $did' "$out/served.json" >/dev/null 2>&1 || stop "resolve: the document at $url is not the one of $did"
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
go run ./cmd/didweb -did "$location" "${args[@]}" >"$work/again.json" 2>"$work/didweb.err" || stop "key: cmd/didweb does not take the key back: $(tail -1 "$work/didweb.err")"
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
while read -r image; do
  [[ $image =~ ^[a-z0-9.-]+(:[0-9]+)?(/[a-z0-9._-]+)+@sha256:[0-9a-f]{64}$ ]] || stop "images: not an image by digest: $image"
done <"$work/images"
go build -o "$work/imageverify" ./cmd/imageverify || stop "images: cmd/imageverify does not build"
# Fewer arguments than any system's limit; the list holds no space.
mapfile -t images <"$work/images"
"$work/imageverify" -key "$out/resolved-key.pub" -repository "$prefix" "${images[@]}" >"$out/images.txt" || true
ok=$(grep -c '^verified  ' "$out/images.txt" || true)
[ "$ok" = "$total" ] || stop "images: $ok of $total verify with the resolved key"
pass "images: $ok of $total verify with the resolved key (signature, SBOM, mock attestation, linux/amd64)"

# control: one read of the registry per image, two keys on the bytes it gave
registry=${prefix%%/*}
fetch() { # <repository> <path> <accept> <file>: sets status; anonymous, HTTPS only, redirects too
  local url="https://$registry/v2/$1/$2" challenge realm service scope
  local get=(curl -q -sS -g -L --max-time 30 --proto '=https' --proto-redir '=https')
  status=$("${get[@]}" ${token:+-H "Authorization: Bearer $token"} -H "Accept: $3" -D "$work/headers" -o "$4" -w '%{http_code}' "$url") \
    || stop "control: $url did not answer"
  [ "$status" = 401 ] && [ -z "$token" ] || return 0
  challenge=$(tr -d '\r' <"$work/headers" | grep -i '^www-authenticate: bearer ' | tail -1) || stop "control: $registry asks for something else than a bearer token"
  realm=$(sed -n 's/.*realm="\([^"]*\)".*/\1/p' <<<"$challenge")
  service=$(sed -n 's/.*service="\([^"]*\)".*/\1/p' <<<"$challenge")
  scope=$(sed -n 's/.*scope="\([^"]*\)".*/\1/p' <<<"$challenge")
  # The registry wrote this URL: it must be one, and not an option of curl's.
  [[ $realm =~ ^https://[A-Za-z0-9.-]+(:[0-9]+)?(/[A-Za-z0-9._~/-]*)?$ ]] || stop "control: $registry sends its readers to no HTTPS address for a token"
  token=$("${get[@]}" -G --data-urlencode "service=$service" --data-urlencode "scope=$scope" "$realm" | jq -er '.token // .access_token') \
    || stop "control: $registry gives no anonymous token for $1"
  [ -n "$token" ] || stop "control: $registry gives an empty token for $1"
  fetch "$@"
}
answer() { # <public key> <signature> <payload>: what openssl says, in lower case; nothing on an error
  { openssl dgst -sha256 -verify "$1" -signature "$2" "$3" 2>/dev/null || true; } | tr '[:upper:]' '[:lower:]'
}
# The private half is dropped in the pipe.
openssl ecparam -name prime256v1 -genkey -noout 2>/dev/null | openssl pkey -pubout >"$out/other-key.pub" 2>/dev/null
openssl pkey -pubin -in "$out/other-key.pub" -noout 2>/dev/null || stop "control: no other key could be made"
! grep -qxF "$(sed -n 2p "$out/other-key.pub")" "$out/resolved-key.pub" || stop "control: the other key is the resolved one"
: >"$out/signatures.jsonl"
for image in "${images[@]}"; do
  digest=${image#*@}
  repository=${image%@*}
  name=${repository#"$registry"/}
  token=""
  fetch "$name" "manifests/${digest/:/-}.sig" application/vnd.oci.image.manifest.v1+json "$work/sig.json"
  [ "$status" = 200 ] || stop "control: no signature is stored for $image (status $status)"
  jq -r '.layers[] | select(.mediaType == "application/vnd.dev.cosign.simplesigning.v1+json")
    | [.digest, .annotations["dev.cosignproject.cosign/signature"] // "-"] | @tsv' "$work/sig.json" >"$work/layers.tsv" \
    || stop "control: the signature manifest of $image could not be read"
  found=false
  while IFS=$'\t' read -r layer value <&3; do
    [[ $layer =~ ^sha256:[0-9a-f]{64}$ ]] || stop "control: the signature manifest of $image names no payload by digest"
    fetch "$name" "blobs/$layer" '*/*' "$work/payload"
    [ "$status" = 200 ] || stop "control: the payload $layer of $image is not there (status $status)"
    [ "sha256:$(sha "$work/payload")" = "$layer" ] || stop "control: the payload of $image is not the one its signature manifest names"
    openssl base64 -d -A <<<"$value" >"$work/signature" 2>/dev/null || continue
    with_resolved=""
    for k in $(seq 1 "$n"); do
      with_resolved=$(answer "$work/$k.pub" "$work/signature" "$work/payload")
      [ "$with_resolved" != "verified ok" ] || break
    done
    [ "$with_resolved" = "verified ok" ] || continue
    jq -e --arg digest "$digest" --arg repository "$repository" '.critical | .type == "cosign container image signature"
      and .image["docker-manifest-digest"] == $digest and .identity["docker-reference"] == $repository' "$work/payload" >/dev/null || continue
    found=true
    break
  done 3<"$work/layers.tsv"
  [ "$found" = true ] || stop "control: no stored signature of $image verifies with the resolved key"
  with_other=$(answer "$out/other-key.pub" "$work/signature" "$work/payload")
  [ "$with_other" = "verification failure" ] || stop "control: with another key openssl answers '${with_other:-an error}' for $image, not a refusal"
  jq -cn --arg image "$image" --arg signature "$value" --arg payload "$(openssl base64 -A -in "$work/payload")" \
    --arg resolved "$with_resolved" --arg other "$with_other" \
    '{image: $image, signature: $signature, payload: $payload, resolvedKey: $resolved, otherKey: $other}' >>"$out/signatures.jsonl"
done
[ "$(wc -l <"$out/signatures.jsonl" | tr -d ' ')" = "$total" ] || stop "control: signatures.jsonl does not hold every image"
pass "control: $total of $total signatures, each read once, verify with the resolved key and are refused with a key made for the run"
"$work/imageverify" -key "$out/other-key.pub" -repository "$prefix" "${images[@]}" >"$out/control-other-key.txt" || true
refused=$(grep -c '^REFUSED .*: ADM-UNSIGNED: ' "$out/control-other-key.txt" || true)
[ "$refused" = "$total" ] || stop "control: cmd/imageverify refuses $refused of $total as unsigned with the other key"
pass "control: cmd/imageverify, given that other key, refuses $refused of $total as ADM-UNSIGNED"

jq -n --arg did "$did" --arg url "$url" --arg tag "$(jq -r .tag "$manifest")" --arg manifest "$(sha "$manifest")" \
  --arg commit "$commit" --arg started "$started" --arg finished "$(date -u +%FT%TZ)" \
  --arg go "$(go env GOVERSION)" --arg openssl "$(openssl version | cut -d' ' -f1-2)" --argjson images "$total" \
  '{did: $did, url: $url, release: $tag, manifestSha256: $manifest, images: $images, commit: $commit,
    startedAt: $started, finishedAt: $finished, go: $go, openssl: $openssl, registryCredentials: false}' >"$out/environment.json"
ended=true
