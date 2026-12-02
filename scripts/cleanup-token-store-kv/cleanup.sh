#!/usr/bin/env bash
# One-off cleanup of upstream token values the token store left in OpenBao KV before it swept
# retired rows' values. Dry run by default: prints counts only, never a value (it never reads a
# data/ path). With --apply it deletes, all versions and metadata, only what the fixed sweep would
# delete: values whose row is neither active nor renewing and has not changed for 10 minutes, and
# values with no row at all that were created more than 10 minutes ago. See README.md.
set -euo pipefail
export LC_ALL=C

usage() {
  cat <<'EOF'
usage: cleanup.sh --openbao-url URL --token-file FILE --kv-prefix PREFIX --psql "COMMAND" [--mount secret] [--apply]

  --openbao-url URL   OpenBao address (for zone B: a kubectl port-forward to ztd-openbao)
  --token-file FILE   a file holding an OpenBao token with list, read and delete on
                      <mount>/metadata/<prefix>/*; read per request, never printed
  --kv-prefix PREFIX  the store's kv_prefix (acquisition.json), e.g. ztd/m3/zone-b/upstream
  --psql "COMMAND"    a psql command line reading SQL on stdin, connected to the store's database
  --mount NAME        the KV v2 mount (default secret)
  --apply             delete; without it nothing is changed
EOF
}

mount=secret apply=false bao='' token_file='' prefix='' psql_cmd=''
while [ $# -gt 0 ]; do
  case "$1" in
    --openbao-url) bao=${2%/}; shift 2 ;;
    --token-file) token_file=$2; shift 2 ;;
    --kv-prefix) prefix=${2%/}; shift 2 ;;
    --psql) psql_cmd=$2; shift 2 ;;
    --mount) mount=$2; shift 2 ;;
    --apply) apply=true; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
done
[ -n "$bao" ] && [ -n "$token_file" ] && [ -n "$prefix" ] && [ -n "$psql_cmd" ] || { usage >&2; exit 2; }
[ -r "$token_file" ] || { echo "token file not readable" >&2; exit 2; }
[[ "$prefix" =~ ^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$ ]] || { echo "kv prefix must be plain path segments" >&2; exit 2; }
for c in curl jq; do command -v "$c" >/dev/null || { echo "$c required" >&2; exit 2; }; done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# The token goes to curl in a header file, never on a command line.
hdr() { printf 'X-Vault-Token: %s\n' "$(tr -d '\r\n' < "$token_file")" > "$work/hdr"; }
meta="$bao/v1/$mount/metadata/$prefix"
call() { # method url -> body on stdout, status in $work/status
  hdr
  curl -sS -o "$work/body" -w '%{http_code}' -H @"$work/hdr" -X "$1" "$2" > "$work/status" || echo 000 > "$work/status"
  rm -f "$work/hdr"
  cat "$work/body" 2>/dev/null || true
}

# 1. Every key under the prefix, page by page (OpenBao's paginated list).
: > "$work/keys"
after=''
while :; do
  q="list=true&limit=1000"; [ -n "$after" ] && q="$q&after=$after"
  page=$(call GET "$meta?$q")
  s=$(cat "$work/status")
  [ "$s" = 404 ] && break
  [ "$s" = 200 ] || { echo "list $prefix: status $s" >&2; exit 1; }
  n=$(jq -r '.data.keys | length' <<<"$page")
  jq -r '.data.keys[]' <<<"$page" >> "$work/keys"
  [ "$n" = 1000 ] || break
  next=$(jq -r '.data.keys[-1]' <<<"$page")
  [[ "$next" > "$after" ]] || break
  after=$next
done
uuid='^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
grep -E "$uuid" "$work/keys" | sort -u > "$work/ids" || true

# 2. The store's rows for the prefix, read-only: id and whether the sweep may take its value.
$psql_cmd -qAtF ' ' -v ON_ERROR_STOP=1 > "$work/rows" <<SQL
SET default_transaction_read_only = on;
BEGIN READ ONLY;
SELECT token_id, CASE WHEN state IN ('active', 'renewing') OR updated_at >= now() - interval '10 minutes'
  THEN 'keep' ELSE 'dead' END FROM upstream_token WHERE token_ref LIKE '${prefix}/%';
COMMIT;
SQL
grep -E '^[0-9a-f-]{36} (keep|dead)$' "$work/rows" | sort > "$work/state" || true

# 3. Classify: join the KV keys with the rows.
join -a1 -e none -o 0,2.2 "$work/ids" "$work/state" > "$work/class"
awk '$2=="dead"{print $1}' "$work/class" > "$work/dead"
awk '$2=="none"{print $1}' "$work/class" > "$work/norow"
keep=$(awk '$2=="keep"' "$work/class" | wc -l | tr -d ' ')

# 4. A key without a row goes only if created more than 10 minutes ago (an activation may still
# be committing a younger one).
: > "$work/orphans"; young=0
cutoff=$(( $(date -u +%s) - 600 ))
while read -r id; do
  [ -n "$id" ] || continue
  body=$(call GET "$meta/$id")
  [ "$(cat "$work/status")" = 200 ] || continue
  ts=$(jq -r '.data.created_time | sub("\\.[0-9]+";"") | fromdateiso8601' <<<"$body")
  if [ "$ts" -lt "$cutoff" ]; then echo "$id" >> "$work/orphans"; else young=$((young + 1)); fi
done < "$work/norow"

total=$(wc -l < "$work/ids" | tr -d ' ')
dead=$(wc -l < "$work/dead" | tr -d ' ')
orphans=$(wc -l < "$work/orphans" | tr -d ' ')
printf '{"prefix":"%s","values":%s,"kept_live_or_recent":%s,"kept_young_without_row":%s,"deletable_retired_or_failed":%s,"deletable_orphans":%s,"apply":%s' \
  "$prefix" "$total" "$keep" "$young" "$dead" "$orphans" "$apply"
if [ "$apply" != true ]; then
  printf '}\n'
  exit 0
fi

# 5. Delete metadata (all versions). The retired values are re-checked by nothing: a retired or
# failed row never becomes live again. Orphans were aged above.
deleted=0 failed=0
while read -r id; do
  [ -n "$id" ] || continue
  call DELETE "$meta/$id" >/dev/null
  case "$(cat "$work/status")" in 204|200) deleted=$((deleted + 1)) ;; *) failed=$((failed + 1)) ;; esac
done < <(cat "$work/dead" "$work/orphans")
printf ',"deleted":%s,"delete_failed":%s}\n' "$deleted" "$failed"
[ "$failed" = 0 ]
