#!/usr/bin/env bash
# Cases for signing-target.sh, and the workflows that use it: no selector or destination on the
# repository, the runner of the kind the labels name, and both settled before the first credential.
#
#   scripts/supplychain/signing-target_test.sh
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
script="$here/signing-target.sh" workflows="$here/../../.github/workflows"
failures=0
ok() { echo "ok    $1"; }
bad() { echo "FAIL  $1"; failures=$((failures + 1)); }
accepted() { local name=$1; shift; if env "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }
refused() { # name reason command...
  local name=$1 reason=$2 out; shift 2
  if out="$(env "$@" 2>&1)"; then bad "$name (accepted)"
  elif grep -q -- "$reason" <<<"$out"; then ok "$name"; else bad "$name (not for '$reason')"; fi
}
accepted "nothing set on the repository" ON_REPOSITORY="   " "$script" repository
refused "a destination on the repository" "POLICY_REGISTRY" ON_REPOSITORY=" POLICY_REGISTRY " "$script" repository
refused "every one of them is named" "SIGNING_KEY_SOURCE HARBOR_HOST" ON_REPOSITORY="SIGNING_KEY_SOURCE  HARBOR_HOST" "$script" repository
refused "a step that passes no list" "ON_REPOSITORY" -u ON_REPOSITORY "$script" repository
accepted "GitHub's runner for GitHub's label" LABELS='["ubuntu-latest"]' RUNNER_ENVIRONMENT=github-hosted "$script" job
accepted "our runner for our labels" LABELS='["self-hosted","ztd-signing"]' RUNNER_ENVIRONMENT=self-hosted "$script" job
accepted "our runner for a label of its own" LABELS='["ztd-signing"]' RUNNER_ENVIRONMENT=self-hosted "$script" job
refused "GitHub's runner for our labels" "name a self-hosted runner" LABELS='["self-hosted","ztd-signing"]' RUNNER_ENVIRONMENT=github-hosted "$script" job
refused "our runner for GitHub's label" "name a github-hosted runner" LABELS='["ubuntu-latest"]' RUNNER_ENVIRONMENT=self-hosted "$script" job
refused "a runner that does not say what it is" "is unknown" -u RUNNER_ENVIRONMENT LABELS='["ubuntu-latest"]' "$script" job
if out="$(env LABELS='["ubuntu-latest"]' RUNNER_ENVIRONMENT=github-hosted RUNNER_NAME=r1 HARBOR_HOST=registry.example "$script" job)" \
  && grep -q '^runner: r1 (github-hosted)' <<<"$out" && grep -q '^HARBOR_HOST: registry.example$' <<<"$out"; then
  ok "the runner and the host in effect are printed"
else bad "the runner and the host in effect are printed"; fi

# In each workflow that signs, every selector or destination it reads is in the list checked on the
# repository, and in the signing job the check comes before any step that names a secret.
selectors='SIGNING_(KEY_SOURCE|TRANSIT_KEY|TRANSIT_PATH|VAULT_ADDR)|METADATA_KEY_SOURCE|HARBOR_(HOST|PROJECT)|POLICY_REGISTRY|CHART_REGISTRY'
for f in $(grep -l 'signing-runner.outputs.labels' "$workflows"/*.yml) "$workflows/ci.yml"; do
  w="$(basename "$f")" missing=""
  for name in $(grep -oE "vars\.($selectors)\b" "$f" | sed 's/^vars\.//' | sort -u); do
    grep -qF "vars.$name != '' && '$name' || ''" "$f" || missing="$missing $name"
  done
  if [ -z "$missing" ]; then ok "$w: every selector and destination is checked on the repository"
  else bad "$w: not checked on the repository:$missing"; fi
  [ "$w" != ci.yml ] || continue
  if awk '
      /^  [a-z-]+:$/ { signing = 0; checked = 0 }
      /runs-on: .*signing-runner\.outputs\.labels/ { signing = 1; jobs++ }
      signing && /signing-target\.sh job/ { checked = 1; good++ }
      /^ *#/ { next }
      signing && !checked && /secrets\.[A-Z]|docker login|registry-login/ { early = 1 }
      END { exit !(jobs > 0 && jobs == good && !early) }' "$f"; then ok "$w: the target is settled before the first credential"
  else bad "$w: the target is settled before the first credential"; fi
done
[ "$failures" -eq 0 ] || { echo "$failures case(s) failed"; exit 1; }
