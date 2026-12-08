#!/usr/bin/env bash
# Builds, once, what the checks read: a copy of HEAD, the test binaries of internal/atls and
# internal/bdd (Go runs in the golang image: the host has no Go), and the logs of the runs.
# Paths and return codes go to $EVAL_ENV_FILE. A step that cannot run leaves its log missing or its rc
# non-zero; the checks then exit 77 or fail on it. Go runs one container at a time, 2 CPUs, -p 2.
set -u
ROOT=$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)
out=$(mktemp -d); L=$out/log; mkdir -p "$L" "$out/rec" "$out/acc" "$out/empty"
{ echo "EVAL_BUILD_DIR=$out"; echo "EVAL_LOG=$L"; echo "EVAL_SRC=$out/src"; echo "EVAL_SRC_IMPL=$out/src-impl"; } >>"$EVAL_ENV_FILE"
mkdir -p "$out/src" && git -C "$ROOT" archive HEAD | tar -x -C "$out/src"
cp "$ROOT/evals/zz_eval_test.go.txt" "$out/src/internal/bdd/zz_eval_test.go"
cp "$ROOT/evals/zz_eval_atls_test.go.txt" "$out/src/internal/atls/zz_eval_test.go"
cp -a "$out/src" "$out/src-impl"
cache=${EVAL_GOCACHE:-$HOME/.cache/godocker}
d=docker; docker info >/dev/null 2>&1 || d="sudo -n docker"
gorun() { # gorun <dir> <cmd...>   (dir is mounted at /src)
  local dir=$1; shift
  $d run --rm --cpus 2 -u "$(id -u):$(id -g)" -v "$dir:/src" -v "$out:/out" -v "$cache/mod:/go/pkg/mod" -v "$cache/build:/gocache" \
    --tmpfs /work:exec,mode=1777 -e HOME=/work -e GOCACHE=/gocache -e GOFLAGS=-buildvcs=false -w /src golang:1.27.0 "$@"
}
step() { local name=$1; shift; "$@" >"$L/$name.log" 2>&1; echo "RC_$name=$?" >>"$EVAL_ENV_FILE"; }

# stand-in openssl binaries: a recording pass-through, and one that accepts every signature
real=$(command -v openssl)
cat >"$out/rec/openssl" <<R
#!/usr/bin/env bash
echo "\$*" >>"/out/log/openssl-calls.txt"
"$real" "\$@"; rc=\$?; echo "  rc=\$rc" >>"/out/log/openssl-calls.txt"; exit \$rc
R
cat >"$out/acc/openssl" <<R
#!/usr/bin/env bash
for a in "\$@"; do [ "\$a" = -verify ] && { echo "Verified OK"; exit 0; }; done
exec "$real" "\$@"
R
chmod +x "$out/rec/openssl" "$out/acc/openssl"

step build_atls gorun "$out/src" go test -c -p 2 -o /out/atls.test ./internal/atls
step build_bdd gorun "$out/src" go test -c -p 2 -o /out/bdd.test ./internal/bdd
T_ATLS='^(TestReportSignaturesVerifyWithOpenSSL|TestReportVerifiesFromBoundedInputs)$'
T_OSSL='^TestReportSignaturesVerifyWithOpenSSL$'
GOP=/usr/local/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
# crun <log name> <dir> <PATH> <pkgdir> <binary> <args...>: a test binary, in the Go image (cgo, openssl, go); extra env in $CENV
crun() { local name=$1 dir=$2 p=$3 pkg=$4 bin=$5; shift 5
  step "$name" gorun "$dir" sh -c 'cd "$1" && shift && exec "$@"' sh "/src/$pkg" env PATH="$p" ${CENV:-} "/out/$bin" "$@"; }
if [ -x "$out/atls.test" ]; then
  crun atls_rec "$out/src" "/out/rec:$GOP" internal/atls atls.test -test.v -test.count=1 -test.run "$T_ATLS"
  crun atls_accept "$out/src" "/out/acc:$GOP" internal/atls atls.test -test.v -test.count=1 -test.run "$T_OSSL"
  for m in none evidence metadata; do CENV="EVAL_EMPTY=$m" crun "atls_empty_$m" "$out/src" "$GOP" internal/atls atls.test -test.v -test.count=1 -test.run '^TestEvalNothingToVerify$'; done
  crun atls_noossl "$out/src" "/out/empty" internal/atls atls.test -test.v -test.count=1 -test.run "$T_OSSL"
fi
if [ -x "$out/bdd.test" ]; then
  CENV="EVAL_EXPECT_REG=0" crun bdd_eval "$out/src" "$GOP" internal/bdd bdd.test -test.v -test.count=1 -test.run '^TestEval'
  crun bdd_dry "$out/src" "/out/empty" internal/bdd bdd.test -test.v -test.count=1 -test.run '^TestEvalZDryRunSkips$'
  CENV="BDD_MODE=strict" crun suite_strict "$out/src" "$GOP" internal/bdd bdd.test -test.v -test.count=1 -test.run '^TestFeatures$' -godog.tags=@ZT-31
  CENV="BDD_MODE=catalogue" crun suite_catalogue "$out/src" "$GOP" internal/bdd bdd.test -test.v -test.count=1 -test.run '^TestFeatures$' -godog.tags=@ZT-31
  CENV="BDD_MODE=cluster-dryrun" crun suite_cluster "$out/src" "/out/empty" internal/bdd bdd.test -test.v -test.count=1 -test.run '^TestFeatures$' -godog.tags=@ZT-31
  crun bdd_steps "$out/src" "$GOP" internal/bdd bdd.test -test.v -test.count=1 -test.run '^TestReportFormatSteps$'
fi

tree() { ( cd "$1" && find . -type f -not -path './internal/bdd/zz_eval_test.go' -not -path './internal/atls/zz_eval_test.go' -not -path './bundles/*' | sort | xargs sha256sum ); }
tree "$out/src" >"$L/tree-before.txt"
step bddpack gorun "$out/src" go run ./cmd/bddpack
step bddpack_check gorun "$out/src" go run ./cmd/bddpack -check
tree "$out/src" >"$L/tree-after.txt"

tree "$out/src-impl" >"$L/impl-before.txt"
python3 - "$out/src-impl/features/annex/annex-a.json" <<'PY' >"$L/impl-edit.txt" 2>&1
import sys
p = sys.argv[1]; s = open(p).read()
i = s.index('"id": "ZT-31"'); j = s.index('}', i)
blk = s[i:j]
blk2 = blk.replace('"status": "pending"', '"status": "implemented"').replace('"cluster": false', '"cluster": true')
assert blk != blk2
open(p, 'w').write(s[:i] + blk2 + s[j:]); print("edited the ZT-31 block of annex-a.json")
PY
step bddpack_impl gorun "$out/src-impl" go run ./cmd/bddpack
tree "$out/src-impl" >"$L/impl-after.txt"
step build_bdd_impl gorun "$out/src-impl" go test -c -p 2 -o /out/bdd-impl.test ./internal/bdd
if [ -x "$out/bdd-impl.test" ]; then
  CENV="EVAL_EXPECT_REG=3" crun impl_reg "$out/src-impl" "$GOP" internal/bdd bdd-impl.test -test.v -test.count=1 -test.run '^TestEvalZRegistered$'
  CENV="BDD_MODE=cluster-dryrun" crun impl_cluster "$out/src-impl" "/out/empty" internal/bdd bdd-impl.test -test.v -test.count=1 -test.run '^TestFeatures$' -godog.tags=@ZT-31
fi
exit 0
