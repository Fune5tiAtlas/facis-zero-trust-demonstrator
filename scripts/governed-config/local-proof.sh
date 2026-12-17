#!/usr/bin/env bash
# Local proof of the five IF-06 configuration classes of scripts/governed-config/local.cjs on the
# services local-up.sh starts: for each class a baseline observation, a change through the governed
# workflow through the identity flow's HTTP boundary (scripts/governed-config/ui-host.mjs: signed
# session, CSRF, the UI's validator, the publisher adapter, the durable journal), an independent approval, merge and deployment by the reconciler, the observed
# effect, then a reviewed revert and the observed baseline again. Before that, the refusals:
# observer writes and invalid values of every class.
#
# Start ui-host.mjs first with the same APPROVERS, LOCAL_RUN and token.
#   GITHUB_TOKEN=<fork writer> APPROVERS=<login,...> LOCAL_RUN=<dir> \
#     scripts/governed-config/local-proof.sh --out DIR [class ...]
#
# APPROVERS lists the only GitHub logins whose approval counts; none of them may be the writer.
# The run waits for each approval (APPROVAL_TIMEOUT seconds, default 21600) and prints the PR it
# waits for to DIR/awaiting.txt. Exit status: failed checks (3 when an approval timed out).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ "${1:-}" = --out ] || { echo "usage: local-proof.sh --out DIR [class ...]" >&2; exit 64; }
out=$2; shift 2; mkdir -p "$out"; chmod 700 "$out"
: "${GITHUB_TOKEN:?}" "${APPROVERS:?}" "${LOCAL_RUN:?}"
repo=Fune5tiAtlas/facis-zero-trust-demonstrator
export CONFIG_BASE=${CONFIG_BASE:-config/zt80-local} CONFIG_PREFIX=${CONFIG_PREFIX:-config/zt80/} CONSUMER=./local.cjs APPROVERS LOCAL_RUN
curl -sf "http://127.0.0.1:${UI_OPERATOR_PORT:-18200}/ztd/api/session" >/dev/null || { echo "start ui-host.mjs first" >&2; exit 64; }
writer=$(GH_TOKEN=$GITHUB_TOKEN gh api user --jq .login)
case ",$APPROVERS," in *",$writer,"*) echo "the writer $writer cannot approve" >&2; exit 64 ;; esac
failures=0
check() { if [ "$2" = "$3" ]; then echo "PASS  $1: $3" | tee -a "$out/verdict.txt"; else echo "FAIL  $1: expected $2, got $3" | tee -a "$out/verdict.txt"; failures=$((failures + 1)); fi; }
# Every command goes to the identity flow's HTTP boundary as the browser sends it (ui-host.mjs):
# session cookie, CSRF token, role from the signed session.
cmd() { # cmd operator|observer TYPE JSON
  local port csrf body status
  port=$([ "$1" = operator ] && echo "${UI_OPERATOR_PORT:-18200}" || echo "${UI_OBSERVER_PORT:-18201}")
  csrf=$(curl -sf "http://127.0.0.1:$port/ztd/api/session" | jq -r .csrf)
  body=$(curl -s -w '\n%{http_code}' -X POST "http://127.0.0.1:$port/ztd/api/journey" -H 'content-type: application/json' \
    -H "x-facis-csrf: $csrf" -d "$(jq -nc --arg t "$2" --argjson d "$3" '{type:$t,data:$d}')")
  status=${body##*$'\n'}; body=${body%$'\n'*}
  jq -c --arg who "$1" --arg t "$2" --argjson req "$3" --argjson s "$status" \
    '{at:(now|todate),who:$who,type:$t,request:$req,status:$s} + (if .error then {code:.error.code} else {} end) + (if .data then {data:.data} else {} end)' \
    <<<"$body" | tee -a "$out/commands.jsonl" | tail -1
}
field() { jq -r "$1" <<<"$2"; }
observe() { # observe KIND TARGET LABEL: the running services' answer, logged with its label
  local o; o=$(node "$here/local.cjs" observe "$1" "$2")
  printf '%s\t%s/%s\t%s\t%s\n' "$(date -u +%FT%TZ)" "$1" "$2" "$3" "$(jq -c .payload <<<"$o")" >> "$out/journey-before-after-revert.tsv"
  jq -c .payload <<<"$o"
}
reconcile() { node "$here/reconcile.mjs" | tee -a "$out/reconciler.jsonl"; }
change_row() { printf '%s\t%s\t%s\t%s\t%s\n' "$1" "$(field .data.change.change_id "$2")" "$(field .data.change.pr_url "$2")" "$(field .data.progress "$2")" "$(field .data.receipt.revision "$2")" >> "$out/change-to-PR.tsv"; }
await_approval() { # until a listed approver approves the PR's head commit
  local pr=${1##*/} head deadline=$(($(date +%s) + ${APPROVAL_TIMEOUT:-21600}))
  head=$(GH_TOKEN=$GITHUB_TOKEN gh api "repos/$repo/pulls/$pr" --jq .head.sha)
  echo "$(date -u +%FT%TZ) awaiting approval of $1 (head $head) by one of $APPROVERS" | tee "$out/awaiting.txt" >&2
  until GH_TOKEN=$GITHUB_TOKEN gh api "repos/$repo/pulls/$pr/reviews?per_page=100" | jq -e --arg h "$head" --arg a "$APPROVERS" \
      'map(select(.state == "APPROVED" and .commit_id == $h and (.user.login | IN($a | split(",")[])))) | length > 0' >/dev/null; do
    [ "$(date +%s)" -lt "$deadline" ] || { echo "approval of $1 timed out" | tee -a "$out/verdict.txt"; exit 3; }
    sleep 20
  done
  GH_TOKEN=$GITHUB_TOKEN gh api "repos/$repo/pulls/$pr/reviews?per_page=100" --jq \
    "map(select(.state == \"APPROVED\" and .commit_id == \"$head\" and (.user.login | IN(\"$APPROVERS\" | split(\",\")[]))))[-1] | {pr:\"$1\",reviewer:.user.login,state:.state,commit:.commit_id,at:.submitted_at}" \
    | tee -a "$out/approvals.jsonl" >&2
  : > "$out/awaiting.txt"
}
until_settled() { # status until verified/rolled-back/rejected, reconciling in between; prints the last
  local id=$1 last
  for _ in $(seq 1 60); do
    last=$(cmd observer config-status "{\"change_id\":\"$id\"}")
    case $(jq -r .data.progress <<<"$last") in verified|rolled-back|rejected) break ;; esac
    reconcile >/dev/null; sleep 3
  done
  echo "$last"
}
change() { jq -nc --arg k "$1" --arg t "$2" --argjson p "$3" '{kind:$k,target:$t,payload:$p}'; }
[ -f "$out/change-to-PR.tsv" ] || printf 'step\tchange_id\tpr_url\tprogress\treceipt_revision\n' > "$out/change-to-PR.tsv"
[ -f "$out/journey-before-after-revert.tsv" ] || printf 'at\tsetting\tlabel\tobserved\n' > "$out/journey-before-after-revert.tsv"

# class: kind target new-payload invalid-payload
class_def() {
  case $1 in
  protected-resource) echo 'protected-resource sample-report {"endpoint":"resource-b"} {"endpoint":"http://127.0.0.1:9"}' ;;
  participant-backend) echo 'participant-backend journey {"backend":"participant-b"} {"backend":"participant-c"}' ;;
  mock-replacement) echo 'mock-replacement protected-resource {"adapter":"real"} {"adapter":"remote"}' ;;
  attestation-procedure) echo 'attestation-procedure zone-a-zone-b {"mode":"server-side"} {"mode":"none"}' ;;
  dns-record) echo 'dns-record zone-a-trust-list {"uri":"https://trust-b.zt80.test/lists/zone-a.json"} {"uri":"http://trust-b.zt80.test/lists/zone-a.json"}' ;;
  *) echo "unknown class $1" >&2; exit 64 ;;
  esac
}
[ $# -gt 0 ] || set -- protected-resource participant-backend mock-replacement attestation-procedure dns-record

# Refusals of every class first, so a pending review cannot hold them back.
echo "== refusals" | tee -a "$out/verdict.txt"
for c in "$@"; do
  read -r kind target next invalid <<<"$(class_def "$c")"
  r=$(cmd observer config-submit "$(change "$kind" "$target" "$next")" || true)
  check "$c: observer submit refused" "403 CFG-NOT-AUTHORISED" "$(field '"\(.status) \(.code)"' "$r")"
  r=$(cmd operator config-submit "$(change "$kind" "$target" "$invalid")" || true)
  check "$c: invalid value $invalid refused" "400 CFG-SCHEMA-INVALID" "$(field '"\(.status) \(.code)"' "$r")"
done
r=$(cmd operator config-submit "$(change mock-replacement participant-backend '{"adapter":"real"}')" || true)
check "real participant backend refused" "400 CFG-REAL-API-UNAVAILABLE" "$(field '"\(.status) \(.code)"' "$r")"

for c in "$@"; do
  read -r kind target next invalid <<<"$(class_def "$c")"
  echo "== $c" | tee -a "$out/verdict.txt"
  before=$(observe "$kind" "$target" baseline)

  sub=$(cmd operator config-submit "$(change "$kind" "$target" "$next")")
  id=$(field .data.change.change_id "$sub"); pr=$(field .data.change.pr_url "$sub"); change_row "$c change" "$sub"
  check "$c: change submitted as a PR" "200 review" "$(field '"\(.status) \(.data.progress)"' "$sub")"
  r=$(cmd observer config-revert "{\"change_id\":\"$id\"}" || true)
  check "$c: observer revert refused" "403 CFG-NOT-AUTHORISED" "$(field '"\(.status) \(.code)"' "$r")"
  reconcile >/dev/null
  check "$c: unapproved PR not merged" open "$(GH_TOKEN=$GITHUB_TOKEN gh api "repos/$repo/pulls/${pr##*/}" --jq .state)"
  check "$c: running setting unchanged while in review" "$before" "$(observe "$kind" "$target" in-review)"
  await_approval "$pr"
  done1=$(until_settled "$id"); change_row "$c change settled" "$done1"
  check "$c: change verified by read-back" "verified true" "$(field '"\(.data.progress) \(.data.readBack.matched)"' "$done1")"
  check "$c: observed after the change" "$next" "$(observe "$kind" "$target" after-change)"

  rev=$(cmd operator config-revert "{\"change_id\":\"$id\"}")
  rid=$(field .data.change.change_id "$rev"); change_row "$c revert" "$rev"
  check "$c: revert submitted as a PR" "200 review" "$(field '"\(.status) \(.data.progress)"' "$rev")"
  await_approval "$(field .data.change.pr_url "$rev")"
  done2=$(until_settled "$rid"); change_row "$c revert settled" "$done2"
  check "$c: revert rolled back by read-back" "rolled-back true" "$(field '"\(.data.progress) \(.data.readBack.matched)"' "$done2")"
  check "$c: observed after the revert equals the baseline" "$before" "$(observe "$kind" "$target" after-revert)"
done
echo "failures: $failures" | tee -a "$out/verdict.txt"
exit "$failures"
