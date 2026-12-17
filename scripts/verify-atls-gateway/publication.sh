# shellcheck shell=bash disable=SC2154,SC2034 # the variables of verify.sh, which sources this file
# verify.sh --publication: the gateway's measurement in TRAIN before the gateway, on an install and on an
# upgrade, for both roles (ZT-35). Sourced by verify.sh once zone A has its base releases, its TRAIN
# stand-in and an empty list. It runs twice, once per form the lifecycle step has:
#   publish   the deployment publishes its own measurement (LIFECYCLE_PUBLISH_RECORD);
#   verify    the framework's one writer publishes and the deployment proves it (LIFECYCLE_VERIFY_RECORD),
#             with no token of its own.
# Each form installs a first version and upgrades to a second: another image digest and another attested
# configuration, so another measurement. Every attempt is the same installer command, the attester's new
# material, the attester and the gateway in one run; what changes is the record it is given or TRAIN's
# answer. After a refusal the release's revision, the pods of both roles, the attester's pods and its
# material must be the ones from before (a running attester reads its log on every report, so new material
# alone already changes what the running gateway presents), and the refusal's reason the one the case is about.

gateway_release=ztd-atls-gateway
list_url() { echo "$TSPA_URL/tspa/v1/$train_framework/trust-list"; }
# in_train: the gateway's measurements as a reader of the list sees them, a JSON array.
in_train() {
  curl -sS --max-time 10 "$(list_url)" | jq -cS --arg name "spiffe://zone-a/gateway" '
    [(.TrustServiceStatusList.TrustServiceProviderList.TrustServiceProvider // [])[]
     | select(tojson | contains($name)) | .. | objects | select(.Type? == "TEEM-sha256") | .Value] | sort'
}
# stale_reads true|false: from now on every read of the list answers with the list as it is now,
# whatever is written after; false ends it.
stale_reads() {
  curl -sS --max-time 10 -o /dev/null -X POST --data-binary "{\"on\": $1}" "${TSPA_URL%/tspa-service}/__fake/stale-reads"
}
# read_state COMMAND...: the answer of a read, asked again while the API server gives none: a busy machine is
# not a result. Without an answer the run stops.
read_state() {
  local answer
  for _ in 1 2 3 4 5 6; do
    if answer=$("$@" 2>/dev/null) && [ -n "$answer" ]; then echo "$answer"; return; fi
    sleep 5
  done
  echo "no answer from the cluster: $*" >&2
  return 1
}
revision() {
  local releases
  releases=$(read_state helm --kubeconfig "$work/kubeconfig-a" list -n ztd-data -o json) || return 1
  jq --arg r "$gateway_release" '([.[] | select(.name == $r) | .revision | tonumber] | first) // 0' <<<"$releases"
}
# gateway_pods: the pods of both roles that are not going away: role, uid, image digest, ready.
gateway_pods() {
  local pods
  pods=$(read_state k a -n ztd-data get pods -l app.kubernetes.io/name=atls-gateway -o json) || return 1
  jq -cS '[.items[] | select(.metadata.deletionTimestamp == null)
    | {role: .metadata.labels["app.kubernetes.io/component"], uid: .metadata.uid, name: .metadata.name,
       image: (.spec.containers[] | select(.name == "atls-gateway") | .image | sub(".*@"; "")),
       ready: any(.status.conditions[]?; .type == "Ready" and .status == "True")}] | sort_by(.role, .uid)' <<<"$pods"
}
# attester_pods: the pods that hold the zone's attestation material and are not going away.
attester_pods() {
  local pods
  pods=$(read_state k a -n ztd-mgmt get pods -l 'app.kubernetes.io/name in (cmcd, estserver)' -o json) || return 1
  jq -cS '[.items[] | select(.metadata.deletionTimestamp == null)
    | {role: .metadata.labels["app.kubernetes.io/name"], uid: .metadata.uid, name: .metadata.name,
       ready: any(.status.conditions[]?; .type == "Ready" and .status == "True")}] | sort_by(.role, .uid)' <<<"$pods"
}
# material: the Secret and the ConfigMap the attester and its server read, each with its version on the cluster.
material() {
  local objects
  objects=$(read_state k a -n ztd-mgmt get secrets,configmaps --no-headers -o custom-columns=NAME:.metadata.name,VERSION:.metadata.resourceVersion) || return 1
  jq -cnR '[inputs | split(" +"; null) | select(.[0] == "cmcd-material" or .[0] == "attestation-metadata") | {name: .[0], version: .[1]}] | sort_by(.name)' <<<"$objects"
}
# writer ACTION RECORD: the publisher run by the list's own writer, outside the deployment.
writer() {
  OIDC_CLIENT_ID=publisher OIDC_CLIENT_SECRET=$train_secret OIDC_TOKEN_URL=${TSPA_URL%/tspa-service}/realms/test/protocol/openid-connect/token \
    scripts/train-publish/publish.sh "$1" --record "$2" --out "$work/writer" >>"$out/$form-writer.txt" 2>&1
}
# attempt NAME: the installer's command for the attester and the gateway, with the environment it is called
# in. The evidence kept is of the publication before the run's first release (the gateway's own step repeats it).
# It leaves the state before and after in before_* and after_*, the exit status in rc, the refusal in
# message, the publisher's evidence in evidence, and one line in publication.jsonl.
attempt() {
  local name=$1 log=$out/$form-$stage-$1.txt
  rc=0
  before_revision=$(revision) before_pods=$(gateway_pods) before_attester=$(attester_pods) before_material=$(material)
  install_releases a "$log" ztd-estserver ztd-cmcd "$gateway_release" || rc=$?
  after_revision=$(revision) after_pods=$(gateway_pods) after_attester=$(attester_pods) after_material=$(material)
  message=$(sed -nE 's/^(install-zone: |step .* FAILED: release [^:]*: )//p' "$log" | tail -1)
  evidence=$(sed -nE 's/^TRAIN (publish|verify): //p' "$log" | head -1)
  jq -cn --arg form "$form" --arg stage "$stage" --arg case "$name" --argjson exit "$rc" --arg message "$message" \
    --argjson evidence "${evidence:-null}" --argjson rb "$before_revision" --argjson ra "$after_revision" \
    --argjson pb "$before_pods" --argjson pa "$after_pods" --argjson ab "$before_attester" --argjson aa "$after_attester" \
    --argjson mb "$before_material" --argjson ma "$after_material" \
    '{form: $form, stage: $stage, case: $case, exit: $exit, message: $message, train: $evidence,
      release_revision: {before: $rb, after: $ra}, pods: {before: $pb, after: $pa},
      attester: {before: $ab, after: $aa}, material: {before: $mb, after: $ma}}' >>"$out/publication.jsonl"
}
# refused NAME REASON [OUTCOME] [STATUS]: the attempt failed for REASON (words of its message), with the
# publisher's OUTCOME and HTTP STATUS when it got that far, and left the release and both roles alone.
refused() {
  local name=$1 reason=$2 outcome=${3:-none} status=${4:-}
  attempt "$name"
  local got
  got=$(jq -r '.outcome // "none"' <<<"${evidence:-null}")
  if [ "$rc" = 0 ]; then fail "$form, $stage, $name: the gateway was deployed"
  elif [[ "$message" != *"$reason"* ]] || [ "$got" != "$outcome" ]; then
    fail "$form, $stage, $name: refused for another reason ($got): $message"
  elif [ -n "$status" ] && [ "$(jq -r '.tspa.status' <<<"$evidence")" != "$status" ]; then
    fail "$form, $stage, $name: TRAIN answered $(jq -r '.tspa.status' <<<"$evidence"), not $status"
  elif [ "$before_revision" != "$after_revision" ] || [ "$before_pods" != "$after_pods" ]; then
    fail "$form, $stage, $name: refused, but the release or its pods changed: revision $before_revision to $after_revision"
  elif [ "$before_attester" != "$after_attester" ] || [ "$before_material" != "$after_material" ]; then
    fail "$form, $stage, $name: refused, but the attester or its material changed: $before_attester, $before_material to $after_attester, $after_material"
  else
    pass "$form, $stage, $name: refused$([ "$got" = none ] || echo " ($got)"); release at revision $after_revision, $(jq -r 'group_by(.role) | map("\(length) \(.[0].role)") | if . == [] then "no pod of either role" else join(" and ") + " pod as before" end' <<<"$after_pods"), $(jq -r 'if . == [] then "no attester" else "the attester and its material as before" end' <<<"$after_attester")"
  fi
}
# deployed ACTION: the attempt went ahead on the publisher's proof, and both roles run the new version:
# every pod is new, ready, of the version's image, and started on evidence it verified.
deployed() {
  local outcome role pod n=0 ok=true
  [ "$1" = publish ] && outcome=published || outcome=verified
  attempt confirmed
  if [ "$rc" != 0 ]; then fail "$form, $stage, confirmed: refused: $message"; return; fi
  if ! jq -e --arg v "$value" --arg o "$outcome" '.outcome == $o and (.after | index($v) != null)
      and ($o != "published" or (.before | index($v) == null))' <<<"${evidence:-null}" >/dev/null; then
    fail "$form, $stage, confirmed: deployed without the proof that this run published it: $evidence"; return
  fi
  if ! jq -e --argjson before "$before_attester" '([.[].role] | unique) == ["cmcd", "estserver"] and all(.ready and (.uid as $u | all($before[]; .uid != $u)))' \
      <<<"$after_attester" >/dev/null || ! jq -e --argjson before "$before_material" 'length == 2 and all(.version as $v | all($before[]; .version != $v))' \
      <<<"$after_material" >/dev/null; then
    fail "$form, $stage, confirmed: the same run did not bring the attester to the new material: $before_attester, $before_material to $after_attester, $after_material"; return
  fi
  if [ "$after_revision" != $((before_revision + 1)) ]; then fail "$form, $stage, confirmed: revision $before_revision to $after_revision"; return; fi
  for role in ingress egress; do
    jq -e --arg role "$role" --arg image "$digest_gateway" --argjson before "$before_pods" '
      [.[] | select(.role == $role)] | length > 0 and all(.ready and .image == $image and (.uid as $u | all($before[]; .uid != $u)))' \
      <<<"$after_pods" >/dev/null || { ok=false; fail "$form, $stage, confirmed, $role: not a new, ready pod of the version's image: $after_pods"; }
    for pod in $(jq -r --arg role "$role" '.[] | select(.role == $role) | .name' <<<"$after_pods"); do
      if k a -n ztd-data logs "$pod" -c atls-gateway --tail=-1 2>/dev/null | grep '^{' \
          | jq -es 'any(.[]; .decision == "started" and .reason == "evidence_verified")' >/dev/null; then n=$((n + 1))
      else ok=false; fail "$form, $stage, confirmed, $role: the pod did not start on evidence it verified"; fi
    done
  done
  [ "$ok" = false ] || pass "$form, $stage, confirmed ($outcome ${value:0:12}…): revision $before_revision to $after_revision, both roles on new, ready pods ($n) of the version's image, started on evidence they verified; the attester on its new material in the same run"
}
# version N: what the run deploys from now on: the zone file, the configuration, the signed material, and
# the measurement record.
version() {
  config_dir=$work/config-$1 material=$work/material-$1 record=$out/record-$1.json
  digest_gateway=${digests[$1]} other_record=$out/record-$((3 - $1)).json
  value=$(jq -r .measurement.value "$record")
  zone_file a
}

step "Two versions of the gateway: two image digests, two attested configurations, two measurements"
docker build -q --platform "$platform" --label ztd.facis.io/proof-version=2 -f deployment/docker/atls-gateway/Dockerfile \
  -t "$host_reg/atls-gateway:atls-2" . >/dev/null
docker push -q "$host_reg/atls-gateway:atls-2" >/dev/null
digests=("" "$digest_gateway" "$(docker image inspect --format '{{json .RepoDigests}}' "$host_reg/atls-gateway:atls-2" | jq -r --arg r "$host_reg/atls-gateway@" '[.[] | select(startswith($r))][0] | sub(".*@"; "")')")
mkdir "$work/config-1" "$work/config-2"
cp deployment/attestation/zone-a.json "$work/config-1/"
jq '(.components[] | select(.name == "atls-gateway") | .oci_config.process.env) += ["PROOF_VERSION=2"]' deployment/attestation/zone-a.json >"$work/config-2/zone-a.json"
for n in 1 2; do
  scripts/attestation-provision/sign.sh --key "$pki/signer.key" --cert "$pki/signer.pem" --ca "$pki/metadata-ca.pem" \
    --zone "$work/config-$n/zone-a.json" --out "$work/material-$n" --signed-at "$started" --bin "$work/bin" >>"$out/sign-a.log" 2>&1
  digest_gateway=${digests[$n]}
  record a "$out/record-$n.json" "" "$work/material-$n"
done
if jq -es '.[0].image != .[1].image and .[0].measurement.value != .[1].measurement.value' "$out/record-1.json" "$out/record-2.json" >/dev/null; then
  pass "the two versions differ in image digest and in measurement ($(jq -r '.measurement.value[:12]' "$out/record-1.json")…, $(jq -r '.measurement.value[:12]' "$out/record-2.json")…)"
else
  fail "the two versions are not two versions"; finish verify-train-publication
fi
k a -n ztd-data create secret tls atls-gateway-tls --cert="$pki/gateway-a.pem" --key="$pki/gateway-a.key" >/dev/null

for form in publish verify; do
  for stage in install upgrade; do
    step "$stage, $([ "$form" = publish ] && echo "the deployment publishes" || echo "another writer publishes and the deployment proves it")"
    version "$([ "$stage" = install ] && echo 1 || echo 2)"
    tspa_open a || { fail "no TRAIN stand-in"; finish verify-train-publication; }
    train_before=$(in_train)
    named=LIFECYCLE_PUBLISH_RECORD
    if [ "$form" = verify ]; then named=LIFECYCLE_VERIFY_RECORD; fi
    # The record: none; this version's measurement with another version's image; this image with another
    # version's measurement, which is not the one of the material the same run delivers.
    refused no-record "deployed only with its measurement in TRAIN"
    jq --slurpfile o "$other_record" '.image = $o[0].image' "$record" >"$work/mixed-image.json"
    export "$named=$work/mixed-image.json"
    refused record-of-another-image "not of the image this release runs"
    jq --slurpfile o "$other_record" '.measurement = $o[0].measurement' "$record" >"$work/mixed-configuration.json"
    export "$named=$work/mixed-configuration.json"
    refused record-of-another-configuration "not of the attestation material this run delivers"
    export "$named=$record"
    not_proven="not proven published in TRAIN"
    TSPA_URL=http://127.0.0.1:1/tspa-service refused train-unreachable "$not_proven" transport-failure
    if [ "$form" = publish ]; then
      OIDC_CLIENT_ID=weak refused write-refused "$not_proven" write-rejected 403
      OIDC_CLIENT_ID=ghost refused write-ignored "$not_proven" write-unconfirmed 200
    else
      unset OIDC_TOKEN_URL OIDC_CLIENT_ID OIDC_CLIENT_SECRET
      refused not-published-yet "$not_proven" not-published
    fi
    if [ "$(in_train)" = "$train_before" ]; then pass "$form, $stage: TRAIN still holds $train_before after these refusals"
    else fail "$form, $stage: TRAIN changed from $train_before to $(in_train)"; fi
    # The read that diverges: the write is stored, and readers are still answered with the list from before.
    stale_reads true
    if [ "$form" = verify ] && writer publish "$record"; then fail "$form, $stage: the writer called a write it could not read back published"; fi
    refused read-diverges "$not_proven" not-published
    seen=$(in_train)
    stale_reads false
    if [ "$seen" = "$train_before" ] && jq -e --arg v "$value" 'index($v) != null' <<<"$(in_train)" >/dev/null; then
      pass "$form, $stage, read-diverges: the write was stored and readers were still given $seen, which is what the refusal was for"
    else
      fail "$form, $stage, read-diverges: readers were given $seen, and the list holds $(in_train)"
    fi
    # The list back as it was before the stage, so that the next run cannot find the
    # measurement already there.
    if [ "$stage" = install ]; then writer remove "$record" || true; else writer prune "$other_record" || true; fi
    if [ "$(in_train)" != "$train_before" ]; then fail "$form, $stage: the list was not put back to $train_before: $(in_train)"; fi
    # The same command again, with TRAIN's answer the only difference.
    if [ "$form" = verify ]; then writer publish "$record" || fail "$form, $stage: the writer's publication: $(tail -1 "$out/$form-writer.txt")"; fi
    deployed "$form"
    if [ "$form" = verify ]; then writer prune "$record" || fail "$form, $stage: the writer's prune: $(tail -1 "$out/$form-writer.txt")"; fi
    if [ "$(in_train)" = "[\"$value\"]" ]; then pass "$form, $stage: the entry holds the running version's measurement alone"
    else fail "$form, $stage: the entry holds $(in_train)"; fi
    unset "$named"
    tspa_close
  done
  # The next form starts as this one did: no release, no entry.
  tspa_open a
  KUBECONFIG="$work/kubeconfig-a" LIFECYCLE_RELEASE=$gateway_release LIFECYCLE_NAMESPACE=ztd-data scripts/lifecycle.sh uninstall >"$out/$form-uninstall.txt" 2>&1 \
    || fail "$form: the uninstall: $(tail -1 "$out/$form-uninstall.txt")"
  writer remove "$record" || fail "$form: the removal of the entry: $(tail -1 "$out/$form-writer.txt")"
  k a -n ztd-data wait --for=delete pod -l app.kubernetes.io/name=atls-gateway --timeout=120s >/dev/null 2>&1 || true
  if [ "$(revision):$(gateway_pods):$(in_train)" = "0:[]:[]" ]; then pass "$form: uninstalled, no pod of either role, no entry in TRAIN"
  else fail "$form: left behind: revision $(revision), pods $(gateway_pods), TRAIN $(in_train)"; fi
  tspa_close
done
digest_gateway=${digests[1]}
