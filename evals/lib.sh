# Shared helpers for the checks. The setup ran ./internal/atls once in Docker; $ATLS_LOG is the log.
# usage: need_pass "TestName" "TestName/sub_name" ...   (every one must have printed PASS)
# usage: need_count "TestName/" N                        (at least N passing subtests)
log_ok() {
  [ -n "${ATLS_LOG:-}" ] && [ -f "$ATLS_LOG" ] || { echo "no test log (setup did not run)"; exit 77; }
  grep -q '^go test exit: ' "$ATLS_LOG" || { echo "test log incomplete"; exit 77; }
  if grep -q -E '^(--- FAIL|FAIL\b|panic:)' "$ATLS_LOG"; then echo "package run has failures:"; grep -E -- '--- FAIL|^FAIL|panic:' "$ATLS_LOG" | head -20; fi
  grep '^uptime' "$ATLS_LOG" | sed 's/^/host: /'
}
need_pass() {
  log_ok; local rc=0 n
  for n in "$@"; do
    if grep -F -q -- "--- PASS: $n (" "$ATLS_LOG"; then echo "PASS  $n"; else
      echo "NOT PASSING  $n"; grep -F -- "--- FAIL: $n" "$ATLS_LOG" | head -3; rc=1; fi
  done
  [ $rc -eq 0 ] || exit 1
}
need_count() {
  local p="$1" min="$2" c
  c=$(grep -F -c -- "--- PASS: $p" "$ATLS_LOG")
  echo "$c passing under $p (need $min)"
  [ "$c" -ge "$min" ] || exit 1
}
need_close_lines() { # pattern min
  local c; c=$(grep -E -c -- "CLOSE $1" "$ATLS_LOG"); echo "$c CLOSE lines matching '$1' (need $2)"
  [ "$c" -ge "$2" ] || exit 1
}
REPO="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/.." && git rev-parse --show-toplevel)"
