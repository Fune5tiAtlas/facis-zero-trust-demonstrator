# shellcheck shell=bash disable=SC2154,SC2015,SC2016
# Sourced by verify.sh (and by test-restore.sh, with a stub kubectl): the undoing of everything the
# proof changes, the revocation probe's URL during the proof, the refusals that come before the proof
# changes anything, and the cleanup with the run's final result. Not run on its own.
#
# Expects from the caller: kz and kd (kubectl on the zone's and the demonstrator's context), say and
# refuse, ZCTX, DCTX, NSM, NSD, NSB, NS_SCRATCH, GW_PODS, PROBE_LIST, PROBE_URL, ZONE_URL, EVIDENCE,
# LOG, work and FAILED.

# ---- restoration of everything the proof changes
# RESTORE holds one command per change still to undo, the last change last. A command that fails stays
# in the list, to be tried again (by the next restore_all; the cleanup tries twice), and a command
# still failing at the end is named in the run's final result and counted as a failure.
RESTORE=()
RESTORE_RETRY_DELAY=5
undo_last() { # undo_last: the last change undone; it leaves the list only when its command succeeded
  local n=${#RESTORE[@]}
  [ "$n" -gt 0 ] || return 0
  if eval "${RESTORE[n-1]}" >>"$LOG" 2>&1; then RESTORE=("${RESTORE[@]:0:n-1}"); return 0; fi
  say "restore failed, kept to be tried again: ${RESTORE[n-1]}"
  return 1
}
restore_all() { # every change still in the list, the last first; the ones that fail stay in the list
  local i left=()
  for (( i=${#RESTORE[@]}-1; i>=0; i-- )); do
    if ! eval "${RESTORE[i]}" >>"$LOG" 2>&1; then
      say "restore failed, kept to be tried again: ${RESTORE[i]}"
      left=("${RESTORE[i]}" "${left[@]}")
    fi
  done
  RESTORE=("${left[@]}")
}
# q <word>: the word quoted for a shell, for the commands printed to be run by hand
q() { printf '%q' "$1"; }
# as_typed <command>: a restore command as an operator types it (kubectl with its context, quoted).
# Plain string substitution: a context may hold any character (an EKS ARN holds '/').
as_typed() {
  local s=" $1" p zr dr
  zr="kubectl --context $(q "$ZCTX") "; dr="kubectl --context $(q "$DCTX") "
  for p in ' ' ';' '&' '|' '{' '('; do
    s=${s//"${p}kz "/"${p}${zr}"}
    s=${s//"${p}kd "/"${p}${dr}"}
  done
  printf '%s\n' "${s# }"
}

# ---- the revocation probe's URL during the proof
# The zone gateway reads the URL from its configuration (key relay of the ConfigMap otel-gateway, as
# the installer rendered it from telemetryExport.revocationStatusListUrl) when it starts. relay.orig
# is that configuration as found, relay.probe the same text with the one occurrence of the URL
# replaced. Both changes are JSON patches whose first operation tests that data.relay still holds the
# text the proof expects, so an edit made by someone else meanwhile is never overwritten.
GW_CONFIG=otel-gateway
URL_SWITCHED=no
PROBE_URL_LEFT=no
PROBE_OUTCOME=""
ORIG_URL=""
gw_relay() { # gw_relay <file>: data.relay as it is now, byte for byte; fails when it cannot be read
  kz -n "$NSM" get configmap "$GW_CONFIG" -o json >"$1.json" \
    && jq -e '.data.relay | type == "string"' "$1.json" >/dev/null \
    && jq -j '.data.relay' "$1.json" >"$1"
}
gw_swap() { # gw_swap <expected file> <new file>: data.relay becomes the new text only if it holds the expected one
  jq -n --rawfile from "$1" --rawfile to "$2" \
    '[{op: "test", path: "/data/relay", value: $from}, {op: "replace", path: "/data/relay", value: $to}]' >"$work/relay-patch.json" \
    && kz -n "$NSM" patch configmap "$GW_CONFIG" --type=json --patch-file "$work/relay-patch.json"
}
relay_targets_probe() { # relay_targets_probe <file>: the configuration's revocation target is PROBE_URL
  python3 -c '
import sys, yaml
try:
    t = yaml.safe_load(open(sys.argv[1]))["receivers"]["http_check/revocation"]["targets"]
    sys.exit(0 if any(x.get("endpoint") == sys.argv[2] for x in t) else 1)
except Exception:
    sys.exit(2)
' "$1" "$PROBE_URL" 2>/dev/null
}
relay_state() { # relay_state: data.relay now, as original, probe, other or unreadable (copy in relay.now)
  if ! gw_relay "$work/relay.now" 2>>"$LOG"; then echo unreadable
  elif cmp -s "$work/relay.now" "$work/relay.orig"; then echo original
  elif cmp -s "$work/relay.now" "$work/relay.probe"; then echo probe
  else echo other; fi
}
# snapshot_object <kind> <namespace> <name> <file>: the object, without its server-set fields, in the
# file; succeeds only when it was read and written, and the file holds that kind, namespace and name.
snapshot_object() {
  local check='.kind == $k and .metadata.namespace == $ns and .metadata.name == $n' rc
  rm -f "$4"
  kz -n "$2" get "$1" "$3" -o json >"$4.read" 2>>"$LOG" \
    && jq -e --arg k "$1" --arg ns "$2" --arg n "$3" "$check" "$4.read" >/dev/null \
    && jq 'del(.metadata.resourceVersion, .metadata.uid, .metadata.creationTimestamp, .metadata.generation, .metadata.managedFields, .status)' "$4.read" >"$4" \
    && jq -e --arg k "$1" --arg ns "$2" --arg n "$3" "$check" "$4" >/dev/null
  rc=$?
  rm -f "$4.read"
  [ "$rc" = 0 ] || rm -f "$4"
  return "$rc"
}
gw_restart() { kz -n "$NSM" delete pod -l "$GW_PODS" && kz -n "$NSM" rollout status deploy/otel-gateway --timeout=180s; }
# probe_url_plan: reads the gateway's configuration and decides, before the proof changes anything.
# Sets ORIG_URL; writes relay.orig and, when the URL must change, relay.probe. The candidate is
# accepted only when its probe target, read back from it, is PROBE_URL, and when it differs from the
# configuration as found in that target alone.
probe_url_plan() {
  gw_relay "$work/relay.orig" 2>>"$LOG" && [ -s "$work/relay.orig" ] \
    || refuse "the zone gateway's configuration (configmap $NSM/$GW_CONFIG) cannot be read"
  ORIG_URL=$(python3 - "$work/relay.orig" "$PROBE_URL" "$work/relay.probe" <<'PY'
import sys, yaml
text = open(sys.argv[1]).read()
probe = sys.argv[2]
def target(doc):
    targets = doc["receivers"]["http_check/revocation"]["targets"]
    if len(targets) != 1 or not targets[0]["endpoint"]:
        sys.exit("the configuration does not name exactly one revocation probe URL")
    return targets[0]["endpoint"]
try:
    url = target(yaml.safe_load(text))
except (KeyError, IndexError, TypeError, yaml.YAMLError):
    sys.exit("the configuration has no http_check/revocation target")
if url != probe:
    if text.count(url) != 1:
        sys.exit(f"the URL {url} is not written exactly once in the configuration")
    switched = text.replace(url, probe)
    try:
        doc = yaml.safe_load(switched)
        endpoint = target(doc)
    except (KeyError, IndexError, TypeError, yaml.YAMLError):
        sys.exit("the configuration with the URL replaced has no http_check/revocation target")
    # First the probe's target of the candidate, read back from it: replacing the one occurrence of
    # the URL in the text must have made it PROBE_URL (the occurrence may be another, a comment, with
    # the target written in another form).
    if endpoint != probe:
        sys.exit(f"replacing {url} in the configuration's text does not make the probe's target {probe}")
    # Then the rest: the candidate equals the configuration as found everywhere but at that one
    # path. Compared path by path, nothing changed: a node shared through an anchor and its aliases
    # is compared again at each of its other paths, where the replacement shows.
    TARGET = ("receivers", "http_check/revocation", "targets", 0, "endpoint")
    def same(a, b, path=()):
        if path == TARGET:
            return True
        if isinstance(a, dict) and isinstance(b, dict):
            return a.keys() == b.keys() and all(same(a[k], b[k], path + (k,)) for k in a)
        if isinstance(a, list) and isinstance(b, list):
            return len(a) == len(b) and all(same(x, y, path + (i,)) for i, (x, y) in enumerate(zip(a, b)))
        return type(a) is type(b) and a == b
    if not same(yaml.safe_load(text), doc):
        sys.exit("replacing the URL would change more than the probe's target")
    open(sys.argv[3], "w").write(switched)
print(url)
PY
  ) || refuse "the revocation probe's URL cannot be taken from configmap $NSM/$GW_CONFIG"
  if [ "$ORIG_URL" = "$PROBE_URL" ] && [ "$ZONE_URL" != "$PROBE_URL" ]; then
    refuse "the zone gateway already probes the proof's list ($PROBE_URL) and the zone file names $ZONE_URL: an earlier run did not put the URL back. Put back the configuration it kept (otel-gateway-relay.before.yaml in its run directory; the commands are in README.md), then run the proof"
  fi
}
# refuse_old_proof_objects: an earlier version of the proof named its status list like the zone's
# (Deployment and Service status-list, with its label app.kubernetes.io/part-of=verify-observability)
# and its pair proof-gateway-to-status-list. Their leftovers are refused, never deleted: the proof
# never deletes deploy/status-list or svc/status-list. A lookup that fails refuses too.
refuse_old_proof_objects() {
  local found old="" kind
  found=$(kz -n "$NSM" get authorizationpolicy.security.istio.io proof-gateway-to-status-list --ignore-not-found -o name 2>>"$LOG") \
    || refuse "the management namespace $NSM cannot be checked for objects of an earlier proof"
  [ -z "$found" ] || old="authorizationpolicy proof-gateway-to-status-list"
  for kind in deployment.apps service; do
    found=$(kz -n "$NSM" get "$kind" status-list --ignore-not-found -o json 2>>"$LOG") \
      || refuse "the management namespace $NSM cannot be checked for objects of an earlier proof"
    [ -n "$found" ] && jq -e '.metadata.labels["app.kubernetes.io/part-of"] == "verify-observability"' <<<"$found" >/dev/null \
      && old="${old:+$old, }$kind status-list (label app.kubernetes.io/part-of=verify-observability)"
  done
  [ -z "$old" ] || refuse "objects of an earlier version of the proof are in $NSM: $old. The proof does not delete them (status-list is the name of the zone's own status list): remove them by hand, reinstall the zone's status list if it was replaced (README.md), then run the proof"
}
switch_probe_url() { # the gateway probes the proof's list from here on; no-op when it already does
  [ "$ORIG_URL" != "$PROBE_URL" ] || return 0
  cp "$work/relay.orig" "$EVIDENCE/otel-gateway-relay.before.yaml" \
    && cp "$work/relay.probe" "$EVIDENCE/otel-gateway-relay.probe.yaml" || return 1
  URL_SWITCHED=yes
  local patched=yes state
  gw_swap "$work/relay.orig" "$work/relay.probe" >>"$LOG" 2>&1 || patched=no
  state=$(relay_state)
  # The proof made the switch only if its patch succeeded. A refused patch with the proof's URL in
  # force (the same bytes, another configuration that names it, or one that cannot be read) was
  # someone else's switch, or cannot be told apart from it: that configuration stays, and so do the
  # proof's status list and pair, which it may be probing.
  if [ "$patched" = no ] && { [ "$state" = probe ] || [ "$state" = unreadable ] || { [ "$state" = other ] && relay_targets_probe "$work/relay.now"; }; }; then
    URL_SWITCHED=no
    PROBE_URL_LEFT=yes
    local found="$EVIDENCE/otel-gateway-relay.found-at-switch.yaml" what
    if [ "$state" = unreadable ]; then what="could not be read"; else what="already points the probe at $PROBE_URL"; cp "$work/relay.now" "$found" 2>>"$LOG"; fi
    PROBE_OUTCOME="NOT DETERMINED: the proof's patch of configmap $NSM/$GW_CONFIG was refused, and the configuration in force $what: another writer (another run of the proof?) made that switch, or it cannot be told who did. Left in force, with the proof's status list and pair; kept as otel-gateway-relay.found-at-switch.yaml"
    say "NOT DETERMINED: the switch of the revocation probe's URL was refused and configmap $NSM/$GW_CONFIG $what: someone else made that switch, or it cannot be told who did. The proof leaves it in force, and its status list with it."
    say "  To restore the service once that writer is done: compare $(q "$found") with $(q "$EVIDENCE/otel-gateway-relay.before.yaml"), and put the zone's URL ($ORIG_URL) back by hand, guarded by a test of what is in force:"
    say "  jq -n --rawfile from $(q "$found") --rawfile to $(q "$EVIDENCE/otel-gateway-relay.before.yaml") '[{op: \"test\", path: \"/data/relay\", value: \$from}, {op: \"replace\", path: \"/data/relay\", value: \$to}]' | kubectl --context $(q "$ZCTX") -n $(q "$NSM") patch configmap $GW_CONFIG --type=json --patch-file /dev/stdin"
    say "  then restart the gateway (kubectl --context $(q "$ZCTX") -n $(q "$NSM") delete pod -l $GW_PODS) and remove the proof's objects (below)."
    return 1
  fi
  case $patched/$state in
    */probe) ;;
    */original|no/other)
      # Nothing of the proof's is in the ConfigMap: the patch was refused (its test failed, or the
      # API refused it), or it was applied and someone put the configuration as found back. A
      # configuration other than the one found was edited after the plan read it; it is left as is.
      URL_SWITCHED=no
      local why
      if [ "$state" = other ]; then why="configmap $NSM/$GW_CONFIG was edited after the proof read it, and the proof left it as it is"
      elif [ "$patched" = no ]; then why="the patch was refused (see $LOG)"
      else why="the patch was applied, but configmap $NSM/$GW_CONFIG read back as the configuration as found (put back by someone else)"; fi
      say "the revocation probe's URL was not changed: $why"
      return 1;;
    *)
      # Patched, then someone else's edit, or a configuration that cannot be read: the restore
      # reports it and never overwrites it.
      say "configmap $NSM/$GW_CONFIG does not hold the proof's configuration after the switch (edited meanwhile, or unreadable)"
      return 1;;
  esac
  gw_restart >>"$LOG" 2>&1 || return 1
  say "revocation probe: $ORIG_URL -> $PROBE_URL for the run (configmap $NSM/$GW_CONFIG, gateway restarted); the configuration as found: $EVIDENCE/otel-gateway-relay.before.yaml"
}
restore_probe_url() { # the configuration as found, only over the proof's own; then new gateway pods
  [ "$URL_SWITCHED" = yes ] || return 0
  local state how
  state=$(relay_state)
  if [ "$state" = probe ]; then
    gw_swap "$work/relay.probe" "$work/relay.orig" >>"$LOG" 2>&1
    state=$(relay_state)
    how="put back with a JSON patch that first tested it still held the proof's configuration, then compared with cmp"
  else
    how="already the configuration as found when the cleanup read it (compared with cmp), left as it is"
  fi
  local back restart
  back="jq -n --rawfile from $(q "$EVIDENCE/otel-gateway-relay.probe.yaml") --rawfile to $(q "$EVIDENCE/otel-gateway-relay.before.yaml") '[{op: \"test\", path: \"/data/relay\", value: \$from}, {op: \"replace\", path: \"/data/relay\", value: \$to}]' | kubectl --context $(q "$ZCTX") -n $(q "$NSM") patch configmap $GW_CONFIG --type=json --patch-file /dev/stdin"
  restart="kubectl --context $(q "$ZCTX") -n $(q "$NSM") delete pod -l $GW_PODS"
  case $state in
    original)
      URL_SWITCHED=no
      if gw_restart >>"$LOG" 2>&1; then
        PROBE_OUTCOME="restored: \`$ORIG_URL\` again, configmap $NSM/$GW_CONFIG byte for byte as found ($how), gateway restarted"
        say "revocation probe: $ORIG_URL again (configmap $NSM/$GW_CONFIG byte for byte as found: $how; gateway restarted)"
      else
        PROBE_URL_LEFT=yes
        PROBE_OUTCOME="NOT RESTARTED: configmap $NSM/$GW_CONFIG byte for byte as found (\`$ORIG_URL\`; $how), but the gateway's pods were not seen restarted and may still probe \`$PROBE_URL\`; delete them by hand"
        say "NOT RESTARTED: configmap $NSM/$GW_CONFIG is byte for byte as found ($ORIG_URL), but the gateway's pods were not seen restarted and may still probe $PROBE_URL. Restart them by hand:"
        say "  $restart"
      fi;;
    other)
      PROBE_URL_LEFT=yes
      cp "$work/relay.now" "$EVIDENCE/otel-gateway-relay.found-at-restore.yaml" 2>>"$LOG"
      PROBE_OUTCOME="NOT RESTORED: configmap $NSM/$GW_CONFIG holds a third configuration, neither the one found (\`$ORIG_URL\`) nor the proof's (\`$PROBE_URL\`): someone edited it during the run. Left untouched for manual reconciliation; kept as otel-gateway-relay.found-at-restore.yaml beside otel-gateway-relay.before.yaml"
      say "NOT RESTORED: configmap $NSM/$GW_CONFIG holds a third configuration (edited during the run), neither the one found nor the proof's; the proof left it untouched."
      say "  it is kept as $EVIDENCE/otel-gateway-relay.found-at-restore.yaml; reconcile it with $EVIDENCE/otel-gateway-relay.before.yaml by hand (the probe's target must be $ORIG_URL again), then:"
      say "  $restart";;
    *)
      PROBE_URL_LEFT=yes
      PROBE_OUTCOME="NOT RESTORED: configmap $NSM/$GW_CONFIG $( [ "$state" = probe ] && echo "still holds the proof's configuration (\`$PROBE_URL\`)" || echo "could not be read") instead of \`$ORIG_URL\`; put back otel-gateway-relay.before.yaml by hand (README.md)"
      say "NOT RESTORED: configmap $NSM/$GW_CONFIG $( [ "$state" = probe ] && echo "still holds the proof's configuration ($PROBE_URL)" || echo "could not be read") instead of $ORIG_URL. Put the configuration back by hand (the patch refuses if it was edited meanwhile):"
      say "  $back"
      say "  $restart";;
  esac
}

# ---- the cleanup and the run's final result
RUN_COMPLETE=no
# The proof's objects of the management namespace, by name (never by a label: a label selector would
# also remove an object of the zone that carries the proof's label). They are kept while the gateway
# may still probe PROBE_URL, so that the probe keeps a list to read until the URL is put back.
probe_objects() { echo "deployment.apps/$PROBE_LIST service/$PROBE_LIST authorizationpolicy.security.istio.io/proof-gateway-to-$PROBE_LIST configmap/status-list-fixture"; }
cleanup() {
  # Once the cleanup has started it runs to the end: a further INT or TERM (a second Ctrl-C) is
  # ignored, so that the restores, the probe URL's among them, are never cut short.
  trap '' INT TERM
  restore_all
  if [ "${#RESTORE[@]}" -gt 0 ]; then sleep "$RESTORE_RETRY_DELAY"; restore_all; fi
  restore_probe_url
  kz -n "$NSD" delete pod obs-client --ignore-not-found --wait=false >/dev/null 2>&1
  kz -n "$NSD" delete deploy,svc,authorizationpolicy,serviceaccount -l app.kubernetes.io/part-of=verify-observability --ignore-not-found --wait=false >/dev/null 2>&1
  kz -n "$NSM" delete pod obs-gateway-standin --ignore-not-found --wait=false >/dev/null 2>&1
  local objects kept_note="" i
  objects=$(probe_objects)
  if [ "$PROBE_URL_LEFT" = no ]; then
    # shellcheck disable=SC2086
    kz -n "$NSM" delete $objects --ignore-not-found --wait=false >/dev/null 2>&1
  else
    kept_note="kept in $NSM, because the gateway may still probe $PROBE_URL: $objects. Once the gateway's configuration is back and its pods restarted, remove them: kubectl --context $(q "$ZCTX") -n $(q "$NSM") delete $objects --ignore-not-found"
    say "Objects of the proof $kept_note"
  fi
  kd -n "$NSB" delete pod obs-demonstrator-probe log-export-reader --ignore-not-found --wait=false >/dev/null 2>&1
  kz delete namespace "$NS_SCRATCH" --ignore-not-found --wait=false >/dev/null 2>&1
  for i in "${!RESTORE[@]}"; do say "NOT RESTORED (run it by hand): $(as_typed "${RESTORE[i]}")"; done
  # The record (written before the cleanup) gets the cleanup's actual outcome, never an assumed one.
  if [ -f "$EVIDENCE/evidence.md" ]; then
    {
      if [ -n "$PROBE_OUTCOME" ]; then echo; echo "## Revocation probe after the run"; echo; echo "- $PROBE_OUTCOME"; fi
      if [ -n "$kept_note" ]; then echo; echo "## Objects of the proof kept"; echo; echo "- $kept_note"; fi
      if [ "${#RESTORE[@]}" -gt 0 ]; then
        echo; echo "## Restores not done"; echo
        for i in "${!RESTORE[@]}"; do echo "- \`$(as_typed "${RESTORE[i]}")\`"; done
      fi
    } >>"$EVIDENCE/evidence.md"
  fi
  rm -rf "$work"
  local total=$((FAILED + ${#RESTORE[@]}))
  if [ "$RUN_COMPLETE" = yes ]; then
    # The final result, published only now, after the cleanup: the failed checks and the restores not done.
    if [ -f "$EVIDENCE/record.json" ]; then
      jq --argjson failed "$total" --argjson checks "$FAILED" --arg probe "${PROBE_OUTCOME:-not changed}" --arg kept "$kept_note" \
        --args '. + {failed: $failed, failedChecks: $checks, restoresNotDone: $ARGS.positional, probeRestore: $probe, keptObjects: $kept}' \
        "${RESTORE[@]}" <"$EVIDENCE/record.json" >"$EVIDENCE/record.json.new" \
        && mv "$EVIDENCE/record.json.new" "$EVIDENCE/record.json"
    fi
    if [ -f "$EVIDENCE/evidence.md" ]; then
      { echo; echo "## Result"; echo; echo "- Failed: $total ($FAILED checks, ${#RESTORE[@]} restores not done)$( [ "$PROBE_URL_LEFT" = yes ] && echo "; the revocation probe's URL not confirmed back (exit 125)")"; } >>"$EVIDENCE/evidence.md"
    fi
    say "failed: $total ($FAILED checks, ${#RESTORE[@]} restores not done)"
    echo "$EVIDENCE"
    [ "$PROBE_URL_LEFT" = no ] || exit 125
    [ "$total" -le 124 ] || total=124
    exit "$total"
  fi
  # An interrupted or refused run keeps its exit status, except when the gateway's probe URL is not
  # confirmed back.
  [ "$PROBE_URL_LEFT" = no ] || exit 125
}
