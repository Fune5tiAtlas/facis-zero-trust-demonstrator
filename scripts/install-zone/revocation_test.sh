#!/usr/bin/env bash
# The revocation slice of the scenario hooks as the zone installer renders it (docs/scenario-hooks.md):
# zone A's file with the four blocks on (stand-in digests, a test source range) renders the status
# list, the verification service, the seeded credential and the runner, and the three that name the
# demonstrator issuer, its key and its list name the same ones, from the one demonstrator block:
# status list and credential the same issuer and key, the credential's status URI the list's
# canonical URI, the verifier's status prefix that URI's directory, the runner the same list; the jwk
# header (demonstrator.headerJWK) off in the list and the credential alike by default, and on in both
# when the block sets it. With the blocks off the plan lists none of the four; on without
# demonstrator.issuer the run stops. Zone B's file (the W-Stack check, no runner) with its three blocks
# on renders the jwk header in the list and the credential, the credential bound to the wallet's key
# and written for the token store of ztd-m3-b, the verifier calling the wallet's signer and naming
# that store as its one caller, and the list read by the verifier and the wallet's sd-jwt-service. The provisioning
# script's plan (stand-in kubectl and helm, nothing reaches a cluster) leaves the runner's objects out
# on zone B, keeps them on zone A, and refuses zone B's trust-outcome.
#
#   scripts/install-zone/revocation_test.sh
#
# Needs helm, bash 4+ and python3 with PyYAML. Exit status: the number of failed cases.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failures=0
releases="ztd-status-list ztd-verification-service ztd-seed-credential ztd-scenario-hooks"

zone() { # zone <out> <on: 1|0> <issuer> [headerJWK: true|false]
  python3 - "$root/deployment/helm/ztd/zones/zone-a.yaml" "$1" "$2" "$3" "${4:-}" <<'PY'
import sys, yaml
d = yaml.safe_load(open(sys.argv[1]))
for b in ("statusList", "verificationService", "seedCredential", "scenarioHooks"):
    d[b]["install"] = sys.argv[3] == "1"
    d[b]["values"]["image"]["digest"] = "sha256:" + "0" * 64
d["scenarioHooks"]["values"]["service"]["sourceRanges"] = ["198.51.100.7/32"]
d["demonstrator"]["issuer"] = sys.argv[4]
if sys.argv[5]:
    d["demonstrator"]["headerJWK"] = sys.argv[5] == "true"
yaml.safe_dump(d, open(sys.argv[2], "w"), sort_keys=False)
PY
}

zone "$work/on.yaml" 1 https://issuer.zone-a.trust.facis.cloud
# shellcheck disable=SC2086 # one word per release
if ! ZONE_VALUES="$work/on.yaml" RENDER_DIR="$work/on" KUBE_CONTEXT=none "$root/scripts/install-zone/install.sh" render $releases >"$work/on.log" 2>&1; then
  echo "FAIL  the four releases do not render: $(tail -3 "$work/on.log")"; failures=$((failures + 1))
else
  python3 - "$work/on" <<'PY' || failures=$((failures + 1))
import re, sys
d = sys.argv[1]
def env(release, name):
    m = re.search(r'name: %s, value: "([^"]*)"' % name, open(f"{d}/{release}.yaml").read())
    return m.group(1) if m else None
uri = "http://status-list.ztd-mgmt.svc.cluster.local:8080/lists/participant.jwt"
checks = [
    (env("ztd-status-list", "STATUS_LIST_ISSUER"), env("ztd-seed-credential", "SEED_CREDENTIAL_ISSUER"), "issuer: status list vs credential"),
    (env("ztd-status-list", "STATUS_LIST_ISSUER"), env("ztd-scenario-hooks", "SCENARIO_HOOKS_ISSUER"), "issuer: status list vs runner"),
    (env("ztd-status-list", "STATUS_LIST_KEY_VERSION"), env("ztd-seed-credential", "SEED_CREDENTIAL_KEY_VERSION"), "key version: status list vs credential"),
    (env("ztd-status-list", "STATUS_LIST_KEY_VERSION"), "1", "key version pinned by the zone file"),
    (env("ztd-status-list", "STATUS_LIST_HEADER_JWK"), "false", "no jwk header in the lists by default"),
    (env("ztd-seed-credential", "SEED_CREDENTIAL_HEADER_JWK"), "false", "no jwk header in the credential by default"),
    (env("ztd-seed-credential", "SEED_CREDENTIAL_STATUS_URI"), uri, "credential's status URI"),
    (env("ztd-verification-service", "VERIFICATION_SERVICE_STATUS_PREFIXES"), uri.rsplit("/", 1)[0] + "/", "verifier's status prefix"),
    (env("ztd-scenario-hooks", "SCENARIO_HOOKS_STATUS_LIST_URL") + "/lists/" + env("ztd-scenario-hooks", "SCENARIO_HOOKS_STATUS_LIST_NAME") + ".jwt", uri, "runner's list"),
]
bad = [f"{what}: {a!r} != {b!r}" for a, b, what in checks if a != b or a is None]
for b in bad:
    print("FAIL ", b)
if not bad:
    print("ok    the four releases share one issuer and one status list")
sys.exit(1 if bad else 0)
PY
fi

zone "$work/jwk.yaml" 1 https://issuer.zone-a.trust.facis.cloud true
# shellcheck disable=SC2086 # one word per release
if ! ZONE_VALUES="$work/jwk.yaml" RENDER_DIR="$work/jwk" KUBE_CONTEXT=none "$root/scripts/install-zone/install.sh" render $releases >"$work/jwk.log" 2>&1; then
  echo "FAIL  the four releases do not render with demonstrator.headerJWK: $(tail -3 "$work/jwk.log")"; failures=$((failures + 1))
elif [ "$(grep -c 'name: STATUS_LIST_HEADER_JWK, value: "true"' "$work/jwk/ztd-status-list.yaml")" -lt 1 ] ||
     ! grep -q 'name: SEED_CREDENTIAL_HEADER_JWK, value: "true"' "$work/jwk/ztd-seed-credential.yaml" ||
     grep -q 'HEADER_JWK, value: "false"' "$work/jwk/ztd-status-list.yaml" "$work/jwk/ztd-seed-credential.yaml"; then
  echo "FAIL  demonstrator.headerJWK does not reach the status list and the credential alike"; failures=$((failures + 1))
else
  echo "ok    demonstrator.headerJWK puts the jwk in the lists and the credential alike"
fi

zone "$work/off.yaml" 0 https://issuer.zone-a.trust.facis.cloud
ZONE_VALUES="$work/off.yaml" KUBE_CONTEXT=none "$root/scripts/install-zone/install.sh" plan >"$work/off.log" 2>&1 || true
if grep -qE 'ztd-(status-list|verification-service|seed-credential|scenario-hooks)' "$work/off.log"; then
  echo "FAIL  with install false the plan still lists a revocation release"; failures=$((failures + 1))
else
  echo "ok    with install false the plan lists none of the four"
fi

zone "$work/noissuer.yaml" 1 ""
if ZONE_VALUES="$work/noissuer.yaml" KUBE_CONTEXT=none "$root/scripts/install-zone/install.sh" plan >"$work/noissuer.log" 2>&1 \
   || ! grep -q 'without demonstrator.issuer' "$work/noissuer.log"; then
  echo "FAIL  a zone without demonstrator.issuer was not refused: $(tail -2 "$work/noissuer.log")"; failures=$((failures + 1))
else
  echo "ok    without demonstrator.issuer the installer stops"
fi

python3 - "$root/deployment/helm/ztd/zones/zone-b.yaml" "$work/b.yaml" <<'PY'
import sys, yaml
d = yaml.safe_load(open(sys.argv[1]))
for b in ("statusList", "verificationService", "seedCredential"):
    d[b]["install"] = True
yaml.safe_dump(d, open(sys.argv[2], "w"), sort_keys=False)
PY
b_releases="ztd-status-list ztd-verification-service ztd-seed-credential"
# shellcheck disable=SC2086 # one word per release
if ! ZONE_VALUES="$work/b.yaml" RENDER_DIR="$work/b" KUBE_CONTEXT=none "$root/scripts/install-zone/install.sh" render $b_releases >"$work/b.log" 2>&1; then
  echo "FAIL  zone B's three releases do not render: $(tail -3 "$work/b.log")"; failures=$((failures + 1))
else
  python3 - "$work/b" <<'PY' || failures=$((failures + 1))
import re, sys
d = sys.argv[1]
def text(release):
    return open(f"{d}/{release}.yaml").read()
def env(release, name):
    m = re.search(r'name: %s, value: "([^"]*)"' % name, text(release))
    return m.group(1) if m else None
td = "zone-b.trust.facis.cloud"
checks = [
    (env("ztd-status-list", "STATUS_LIST_HEADER_JWK"), "true", "jwk header in the lists"),
    (env("ztd-seed-credential", "SEED_CREDENTIAL_HEADER_JWK"), "true", "jwk header in the credential"),
    (env("ztd-seed-credential", "SEED_CREDENTIAL_HOLDER_TRANSIT_MOUNT"), "ocm/zone-b", "credential bound in the wallet's engine"),
    (env("ztd-seed-credential", "SEED_CREDENTIAL_HOLDER_TRANSIT_KEY"), "wallet-zone-b", "credential bound to the wallet's key"),
    (env("ztd-seed-credential", "SEED_CREDENTIAL_ISSUER"), env("ztd-status-list", "STATUS_LIST_ISSUER"), "issuer: status list vs credential"),
    (env("ztd-verification-service", "VERIFICATION_SERVICE_WSTACK_URL"), "http://ocm-wallet-signer.ztd-mgmt.svc:8080", "verifier calls the wallet's signer"),
    (env("ztd-verification-service", "VERIFICATION_SERVICE_CALLERS"), f"spiffe://{td}/ns/ztd-m3-b/sa/ztd-token-store", "verifier's one caller"),
    (bool(re.search(r"kind: Role\n(?:.*\n){0,4}  namespace: ztd-m3-b", text("ztd-seed-credential"))), True, "credential's Secret in ztd-m3-b"),
    (f'"{td}/ns/ztd-mgmt/sa/ocm-wallet-sdjwt"' in text("ztd-status-list"), True, "list read by the wallet's sd-jwt-service"),
    (f'"{td}/ns/ztd-mgmt/sa/verification-service"' in text("ztd-status-list"), True, "list read by the verifier"),
]
bad = [f"{what}: {a!r} != {b!r}" for a, b, what in checks if a != b or a is None]
for b in bad:
    print("FAIL  zone B", b)
if not bad:
    print("ok    zone B: the jwk header, the wallet-bound credential for ztd-m3-b's store, the verifier calling the signer")
sys.exit(1 if bad else 0)
PY
fi

# The provisioning plan with stand-in tools: kubectl finds no object, no role hooks and no OpenBao;
# helm has no release and dry-runs to an empty manifest. Each call is logged.
mkdir -p "$work/bin"
cat > "$work/bin/kubectl" <<'SH'
#!/usr/bin/env bash
echo "kubectl $*" >> "$STUB_LOG"
# A Secret named in STUB_SECRETS exists; every other read finds nothing. A read with
# --ignore-not-found answers empty for a missing one, and STUB_SECRET_KEYS for one that exists (the
# names of its keys, one per line, as the go-template prints them).
# A read with -o name answers the object's name; the claims named in STUB_PVCS exist; a read of
# the url of verification-service-database answers STUB_URL; STUB_FAIL_READS makes every read fail.
[ -z "${STUB_FAIL_READS:-}" ] || [[ " $* " != *" get "* ]] || exit 1
# exec: its stdin is kept in STUB_STDIN; STUB_FAIL_EXEC makes it fail.
if [[ " $* " == *" exec "* ]]; then cat > "${STUB_STDIN:-/dev/null}"; [ -z "${STUB_FAIL_EXEC:-}" ] || exit 1; exit 0; fi
if [[ " $* " == *" get pvc "*" --ignore-not-found "* ]]; then
  for n in ${STUB_PVCS:-}; do [[ " $* " == *" $n "* ]] && echo "persistentvolumeclaim/$n"; done
  exit 0
fi
if [[ " $* " == *" get secret verification-service-database -o jsonpath="* ]]; then printf '%s' "${STUB_URL:-}" | base64; exit 0; fi
if [[ " $* " == *" get secret "*" --ignore-not-found "* ]]; then
  for n in ${STUB_SECRETS:-}; do
    [[ " $* " == *" $n "* ]] || continue
    if [[ " $* " == *" -o name "* ]]; then echo "secret/$n"; else printf '%s\n' ${STUB_SECRET_KEYS:-}; fi
    exit 0
  done
  exit 0
fi
case " $* " in *" get secret "*) for n in ${STUB_SECRETS:-}; do [[ " $* " == *" $n "* ]] && exit 0; done; exit 1 ;; *" get "*) exit 1 ;; esac
exit 0
SH
cat > "$work/bin/helm" <<'SH'
#!/usr/bin/env bash
echo "helm $*" >> "$STUB_LOG"
case " $* " in *" get manifest "*) exit 1 ;; *" --dry-run=server"*) printf 'MANIFEST:\n---\nNOTES:\n' ;; esac
exit 0
SH
chmod +x "$work/bin/kubectl" "$work/bin/helm"
echo stand-in > "$work/status-token"; echo stand-in > "$work/seed-token"
provision() { # provision <zone file> <values dir> <phase> <log>
  STUB_LOG="$4.calls" PATH="$work/bin:$PATH" PROVISION_ZONE_FILE="$1" PROVISION_VALUES_DIR="$2" \
    STATUS_LIST_TOKEN_FILE="$work/status-token" SEED_TOKEN_FILE="$work/seed-token" \
    "$root/scripts/install-zone/provision-revocation.sh" "$3" > "$4" 2>&1
}
values_b="$root/deployment/helm/values/token-path/zone-b"
values_a="$root/deployment/helm/values/token-path/zone-a"
zone_b="$root/deployment/helm/ztd/zones/zone-b.yaml"
zone_a="$root/deployment/helm/ztd/zones/zone-a.yaml"
if provision "$zone_b" "$values_b" databases "$work/pb-db" && provision "$zone_b" "$values_b" secrets "$work/pb-sec" \
   && grep -q '^PLAN helm   verification-postgres in ztd-mgmt' "$work/pb-db" \
   && grep -q '^PLAN skip   role and database hooks' "$work/pb-db" && grep -q '^PLAN skip   secrets scenario-hooks-bearer' "$work/pb-sec" \
   && grep -q '^PLAN create secret ztd-mgmt/seed-credential-openbao' "$work/pb-sec" \
   && ! grep -q 'ztd-data' "$work/pb-db.calls" "$work/pb-sec.calls"; then
  echo "ok    zone B's provisioning plan leaves the runner's objects and ztd-data alone"
else
  echo "FAIL  zone B's provisioning plan: $(cat "$work/pb-db" "$work/pb-sec" | tail -4 | tr '\n' ' ')"; failures=$((failures + 1))
fi
if ! provision "$zone_b" "$values_b" trust-outcome "$work/pb-out" && grep -q 'declares no runner' "$work/pb-out"; then
  echo "ok    zone B's trust-outcome is refused: no runner"
else
  echo "FAIL  zone B's trust-outcome was not refused: $(tail -2 "$work/pb-out")"; failures=$((failures + 1))
fi
# The two token variables unset, not empty: the script runs with set -u.
if env -u STATUS_LIST_TOKEN_FILE -u SEED_TOKEN_FILE STUB_SECRETS="status-list-openbao seed-credential-openbao" \
     STUB_LOG="$work/pb-keep.calls" PATH="$work/bin:$PATH" PROVISION_ZONE_FILE="$zone_b" PROVISION_VALUES_DIR="$values_b" \
     "$root/scripts/install-zone/provision-revocation.sh" secrets > "$work/pb-keep" 2>&1 \
   && grep -q '^PLAN keep   secret ztd-mgmt/status-list-openbao (exists)' "$work/pb-keep" \
   && grep -q '^PLAN keep   secret ztd-mgmt/seed-credential-openbao (exists)' "$work/pb-keep"; then
  echo "ok    zone B's secrets phase keeps the two token Secrets the recovery tool wrote, with their file variables unset"
else
  echo "FAIL  zone B's secrets phase with both Secrets present: $(tail -2 "$work/pb-keep" | tr '\n' ' ')"; failures=$((failures + 1))
fi
# The seeded credential's Secret holding a generated holder key: every phase stops before it writes.
if ! STUB_SECRETS="seeded-credential" STUB_SECRET_KEYS="credential.sdjwt holder-key.pem" provision "$zone_b" "$values_b" databases "$work/pb-seed" \
   && grep -q 'ztd-m3-b/seeded-credential holds holder-key.pem' "$work/pb-seed" && ! grep -qE '^PLAN (create|helm|apply)' "$work/pb-seed"; then
  echo "ok    zone B stops before it writes when seeded-credential holds a generated holder key"
else
  echo "FAIL  zone B went on over a seeded-credential with a generated holder key: $(tail -2 "$work/pb-seed" | tr '\n' ' ')"; failures=$((failures + 1))
fi
if STUB_SECRETS="seeded-credential" STUB_SECRET_KEYS="credential.sdjwt" provision "$zone_b" "$values_b" databases "$work/pb-seed-wallet" \
   && grep -q '^PLAN helm   verification-postgres in ztd-mgmt' "$work/pb-seed-wallet"; then
  echo "ok    a seeded-credential with the credential alone (bound to the wallet) does not stop zone B"
else
  echo "FAIL  a wallet-bound seeded-credential stopped zone B: $(tail -2 "$work/pb-seed-wallet" | tr '\n' ' ')"; failures=$((failures + 1))
fi
# One database Secret without the other: the run stops, and says to keep the claim and put the missing one back.
# (Without the claim, the URL's Secret alone: no database yet, so the init Secret is put back with the URL's password.)
for pair in "verification-postgres-init:verification-service-database:keep the claim ztd-postgres in ztd-mgmt" \
            "verification-service-database:verification-postgres-init:there is no claim ztd-postgres"; do
  IFS=: read -r there missing says <<<"$pair"
  if ! STUB_SECRETS="$there" provision "$zone_b" "$values_b" databases "$work/pb-$there" \
     && grep -q "$says" "$work/pb-$there" && grep -q "put back $missing" "$work/pb-$there" \
     && ! grep -qiE 'remove|delete' "$work/pb-$there"; then
    echo "ok    $there without $missing: $says, put back $missing, nothing to delete"
  else
    echo "FAIL  $there without $missing: $(tail -2 "$work/pb-$there" | tr '\n' ' ')"; failures=$((failures + 1))
  fi
done
# A password lost with its Secret while the claim holds the database: the run stops before it writes,
# unless a rotation is asked for, which sets the new passwords first; a rotation with nothing lost,
# and a read that fails, stop the run too.
url="postgres://verification:$(printf '%048d' 7 | tr 0 a)@ztd-postgres.ztd-mgmt.svc:5432/verification?sslmode=disable"
check_db() { # check_db <name> <expect: stop|go> <pattern> [VAR=value...]
  local name=$1 want=$2 pattern=$3 log="$work/db-$1"; shift 3
  if env STUB_LOG="$log.calls" PATH="$work/bin:$PATH" PROVISION_ZONE_FILE="$zone_b" PROVISION_VALUES_DIR="$values_b" "$@" \
       "$root/scripts/install-zone/provision-revocation.sh" databases > "$log" 2>&1; then got=go; else got=stop; fi
  if [ "$got" = "$want" ] && grep -qE "$pattern" "$log" && { [ "$want" = go ] || ! grep -qE '^PLAN (create|helm|rotate)' "$log"; } \
     && ! grep -qiE 'remove|delete' "$log"; then
    echo "ok    $name"
  else
    echo "FAIL  $name: $got: $(tail -2 "$log" | tr '\n' ' ')"; failures=$((failures + 1))
  fi
}
check_db "both database Secrets lost under the claim: stop, restore or rotate" stop 'restore both Secrets from a backup.*PROVISION_ROTATE_VERIFIER_DATABASE=yes' \
  STUB_PVCS=ztd-postgres
check_db "both lost under the claim, rotation asked: both roles rotated, then both Secrets" go \
  'PLAN rotate passwords of the roles verification postgres' STUB_PVCS=ztd-postgres PROVISION_ROTATE_VERIFIER_DATABASE=yes
if ! grep -q '^PLAN create secret ztd-mgmt/verification-postgres-init' "$work/db-both lost under the claim, rotation asked: both roles rotated, then both Secrets" \
   || ! grep -q '^PLAN create secret ztd-mgmt/verification-service-database' "$work/db-both lost under the claim, rotation asked: both roles rotated, then both Secrets"; then
  echo "FAIL  the rotation does not write both Secrets"; failures=$((failures + 1))
fi
check_db "only the URL under the claim: stop, the superuser's password is lost" stop 'superuser password was in the lost Secret.*PROVISION_ROTATE_VERIFIER_DATABASE=yes' \
  STUB_PVCS=ztd-postgres STUB_SECRETS=verification-service-database
check_db "only the URL under the claim, rotation asked: the superuser rotated, the init Secret from the URL's password" go \
  'PLAN rotate passwords of the roles postgres in' STUB_PVCS=ztd-postgres STUB_SECRETS=verification-service-database STUB_URL="$url" PROVISION_ROTATE_VERIFIER_DATABASE=yes
check_db "only the URL under the claim, a URL of another shape: stop" stop 'is not postgres://verification:<password>@' \
  STUB_PVCS=ztd-postgres STUB_SECRETS=verification-service-database STUB_URL=postgres://other@host PROVISION_ROTATE_VERIFIER_DATABASE=yes
check_db "the init Secret alone under the claim, rotation asked: stop, put the URL back (nothing is lost)" stop 'put back verification-service-database' \
  STUB_PVCS=ztd-postgres STUB_SECRETS=verification-postgres-init PROVISION_ROTATE_VERIFIER_DATABASE=yes
# The rotation applied: the new passwords reach psql on stdin, never a command line, before any
# Secret is written; a psql that fails stops the run with no Secret written.
rot() { # rot <log> [VAR=value...]
  local log=$1; shift
  : > "$log.stdin"; : > "$log.calls"
  env STUB_LOG="$log.calls" STUB_STDIN="$log.stdin" PATH="$work/bin:$PATH" PROVISION_ZONE_FILE="$zone_b" PROVISION_VALUES_DIR="$values_b" \
    STUB_PVCS=ztd-postgres PROVISION_ROTATE_VERIFIER_DATABASE=yes "$@" \
    "$root/scripts/install-zone/provision-revocation.sh" --apply databases > "$log" 2>&1
}
if rot "$work/rot-apply"; then
  pws=$(sed -n "s/^ALTER ROLE [a-z]* PASSWORD '\([0-9a-f]*\)';\$/\1/p" "$work/rot-apply.stdin")
  exec_at=$(grep -n ' exec -i deploy/ztd-postgres ' "$work/rot-apply.calls" | head -1 | cut -d: -f1 || true)
  create_at=$(grep -n ' create secret generic ' "$work/rot-apply.calls" | head -1 | cut -d: -f1 || true)
  leaked=no; for p in $pws; do grep -qF "$p" "$work/rot-apply.calls" "$work/rot-apply" && leaked=yes; done
  if [ "$(wc -w <<<"$pws")" -eq 2 ] && grep -q '^SET log_statement = none;$' "$work/rot-apply.stdin" && [ "$leaked" = no ] \
     && [ -n "$exec_at" ] && [ -n "$create_at" ] && [ "$exec_at" -lt "$create_at" ] \
     && [ "$(grep -c ' create secret generic verification-' "$work/rot-apply.calls" || true)" -eq 2 ]; then
    echo "ok    the rotation applied: two passwords on psql's stdin, in no argument or output, set before both Secrets are written"
  else
    echo "FAIL  the rotation applied: $(wc -w <<<"$pws") passwords, leaked $leaked, exec at ${exec_at:-none}, first create at ${create_at:-none}"; failures=$((failures + 1))
  fi
else
  echo "FAIL  the rotation applied did not run: $(tail -2 "$work/rot-apply" | tr '\n' ' ')"; failures=$((failures + 1))
fi
if ! rot "$work/rot-fail" STUB_FAIL_EXEC=1 && grep -q 'no Secret was written' "$work/rot-fail" && ! grep -q ' create secret ' "$work/rot-fail.calls"; then
  echo "ok    a rotation psql refuses stops the run with no Secret written"
else
  echo "FAIL  a failed rotation went on: $(tail -2 "$work/rot-fail" | tr '\n' ' ')"; failures=$((failures + 1))
fi
check_db "a rotation asked with nothing lost: stop" stop 'nothing to rotate' \
  STUB_PVCS=ztd-postgres STUB_SECRETS="verification-postgres-init verification-service-database" PROVISION_ROTATE_VERIFIER_DATABASE=yes
check_db "no claim, no Secret: a new database, nothing rotated" go '^PLAN create secret ztd-mgmt/verification-postgres-init'
# On zone A's file: zone B's would stop earlier, on the seeded credential's Secret.
check_db "a read that fails is not taken for an absent claim or Secret: stop" stop 'could not read the claim ztd-mgmt/ztd-postgres' \
  STUB_FAIL_READS=1 PROVISION_ZONE_FILE="$zone_a" PROVISION_VALUES_DIR="$values_a"
provision "$zone_a" "$values_a" databases "$work/pa-db" || true
if grep -q '^PLAN create role and database hooks in ztd-data' "$work/pa-db" && grep -q '^PLAN helm   ztd-postgres in ztd-data' "$work/pa-db"; then
  echo "ok    zone A's provisioning plan still provisions the runner's database"
else
  echo "FAIL  zone A's provisioning plan lost the runner's database: $(tail -3 "$work/pa-db" | tr '\n' ' ')"; failures=$((failures + 1))
fi
exit "$failures"
