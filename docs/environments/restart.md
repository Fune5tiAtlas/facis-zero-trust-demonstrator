# Stopping and starting the zones

What to do when zone A and zone B ([T-Systems OSC](osc.md)) are stopped for a while, for example
when the provider powers the clusters down outside working hours, and started again. A Kubernetes
cluster that starts again is expected to bring most of the demonstrator back without help: the
controllers restart the pods, the connector and the token store log in to OpenBao again on their
own, and SPIRE issues new SVIDs. Three things do not come back on their own:

- **OpenBao is sealed.** It seals itself on every restart and stays not ready until it is unsealed
  by hand ([Secrets, after a restart](../secrets.md#after-a-restart-manual-unseal)). Until then the
  token path refuses.
- **Dates run out during the stop.** The trust zone's DNS signatures, the trust list's credential
  and the gateways' attestation material carry expiry dates. A stopped cluster renews none of them.
  The DNS signatures are renewed on a fixed schedule, not at start, and the credential on the
  writer's next pass once it is due. Of the dated items, only the TSPA's did-configuration is issued
  again at start.
- **Tokens lapse.** Some of OpenBao's tokens are renewed only by an install or an upgrade, and some
  are not renewable.

This page is a procedure. It has not been run on the zones. A stop and start of zone B that follows
it is its test ([The rehearsal](#the-rehearsal-on-zone-b)), before any stop of the zones. The IONOS cluster
is not covered: it has one node, and its mesh comes back when its DaemonSets do
([IONOS](ionos.md)).

## How long a stop can last

Each item below expires on a date or after a lifetime. A stop is safe only if it ends with time
left on all of them, or if the steps [after the start](#after-the-start) renew the item before
anything needs it.

| Item | Lifetime | Renewed by | When it runs out | Source |
| --- | --- | --- | --- | --- |
| DNS signatures of the trust zone (zone B) | 28 days from the last write or re-sign | the zone manager's `keeper` sidecar, every day at 00:05 UTC, never at start | validating resolvers refuse the zone's answers: the parent zone publishes a DS (read on zone B on 28 December 2026) | [TRAIN DNS](../train-dns.md), `deployment/docker/train-zone-manager/zone-keeper.sh` |
| The trust list's credential (zone B) | 30 days from the last publication (`P30D`) | the TRAIN writer, on a pass once the credential is older than six days (`resign.enabled`); on zone B the CronJob `tspa-republish` is suspended (read on zone B on 28 December 2026) | the zone entry's allow list refuses every request (503, `CHAN-TRUST-UNREACHABLE`); the TCR does not check the date | `deployment/helm/train-writer/README.md`, `internal/trustlist/trustlist.go` |
| The TSPA's did-configuration (zone B) | 30 days from issue | the TSPA, at every start and on a read once half the period has passed | gateways with `requireDidVerified: true` refuse their peer | [Publishing to TRAIN](../tspa-publish-api.md), [the zone window](zone-window.md#the-tspas-well-knownvalidity) |
| Signed attestation material (both zones) | 30 days from the release's signing | a new release, or a run of the release workflow on a `candidate/*` branch, then its delivery | the attested channel closes, and the gateway's attestation check fails | [Attestation provisioning](../attestation-provisioning.md) |
| OpenBao verification token (both zones) | 768 h (32 days), periodic | the bootstrap and the verification hook, so only an install or an upgrade of `ztd-openbao` | the hook fails, and the next upgrade stops | [Secrets](../secrets.md) |
| OCM wallet's service token (zone B) | 768 h, periodic | the wallet chart's daily renewal CronJob, and every bootstrap run | the wallet's signer cannot sign | [Secrets, service tokens](../secrets.md#service-tokens) |
| W-Stack status-list and seed-credential tokens (zone B, once installed) | 768 h from the install, not renewable | nothing: a back-out and a new install issue new ones | the status list and the seeded credential cannot sign | [Secrets](../secrets.md) |
| X.509 SVIDs, SPIRE's CA | 4 h, and `ca_ttl` 24 h as read on the zones on 9 December 2026 | SPIRE, while the cluster runs | see [Not stated](#not-stated-in-the-repository) | [the zone window](zone-window.md#1-spire-crds-first) |

The DNS signatures, the trust list's credential and the attestation material carry absolute dates,
so their time runs during a stop. Whether OpenBao counts a token's lifetime while the server is
stopped is not stated in the repository. This page assumes it does, and the rehearsal confirms it.

The longest stop is set by the first of these dates to expire, counted from the stop, with a margin
for the start and its checks. The dates of the zones are recorded [before the stop](#before-the-stop),
outside the repository; this page gives none. A lapsed token is not renewed by this page:

- the W-Stack tokens come back only with a back-out and a new install
  ([Secrets](../secrets.md#kubernetes-auth));
- the verification token and the wallet's token need a recovery. On a participant zone that is a
  mode of `scripts/m3-closeout/openbao_recover.py`, not the five steps of
  [Secrets](../secrets.md#service-tokens), and the repository states no mode that issues the
  verification token again.

## Who holds what

- **The unseal key.** Each zone's OpenBao has one unseal key and no automatic unseal. There are no
  shares held by people. The key is held by the zone's cluster administrators and the bindings
  listed in [Who can unseal the store](../secrets.md#who-can-unseal-the-store).
  `scripts/secrets/unseal.sh` reads it without printing it.
- **The zone operator** runs the steps on a zone. One person changes a cluster at a time, and says
  so to the team before starting and when done.
- **The owner of the TRAIN publication** runs or confirms the TRAIN steps on zone B: the re-sign,
  the credential's renewal and the writer's cycle.

## Reading a date

A read of a date can come back empty without an error: a missing annotation, a document without the
field, an object the query does not match. Every date this page reads goes through this check, in
the shell that runs the steps, so an empty read fails the step. Without a valid date the zone is not
stopped, and after the start the step fails:

```bash
date_or_fail() { if [[ $1 =~ ^20[0-9]{2}-[0-9]{2}-[0-9]{2}T ]]; then echo "$1"; else echo "no valid date: '$1'" >&2; return 1; fi; }
```

## The TRAIN renewal

Run before the stop and after the start, on zone B, by the owner of the TRAIN publication. The zone
manager runs in `ztd-train`, with its `keeper` sidecar (read on zone B on 28 December 2026). `<dir>` is an absolute path outside
the repository, and `<phase>` is `before` or `after`, so that the start does not overwrite what the
stop recorded:

```bash
mkdir -p <dir>/<phase>
kubectl --context zerotrust-b -n ztd-train exec deploy/train-zone-manager -c keeper -- zone-keeper resign-now
ZONE=trust.facis.cloud OUT=<dir>/<phase>/train-dns.md scripts/verify-train-dns/verify.sh
date_or_fail "$(curl -sS --fail https://tspa.facis.cloud/tspa-service/tspa/v1/trust.facis.cloud/vc/trust-list | jq -r '.expirationDate // empty')" > <dir>/<phase>/trust-list-vc-expiry.txt
```

- `resign-now` fails unless the expiry of the served signatures moves. `verify.sh` fails when fewer
  than 7 days of signatures are left (`MIN_SIG_DAYS`). It writes its record to `OUT`, which by
  default is a file beside the script, in the checkout.
- The trust list's credential is renewed by the writer, not by this page: on a pass once the
  credential is older than six days, it re-publishes the list and logs `resigned` with the expiry
  before and after (`expiresBefore`, `expiresAfter`), or `resign-failed`
  (`deployment/helm/train-writer/README.md`). Its expiry is always read on the credential the
  public entry serves (`deployment/helm/tspa-public/README.md`), before the stop and after the
  start: the `expirationDate` above.
- The writer's log only confirms a renewal after the start. It can hold less than the pod's life
  (read on zone B on 28 December 2026: it began at midnight, with no restart), so an earlier
  renewal is not in it. After the start, once the writer is ready after its first pass, the `curl`
  line above runs again, since the first read can come before that pass. When a renewal was due, a
  new `resigned` line and a served `expirationDate` later than the one recorded before the stop
  confirm it:

  ```bash
  kubectl --context zerotrust-b -n ztd-train-writer logs deploy/train-writer | grep -E '"event":"resign(ed|-failed)"' | tail -1
  ```

## Before the stop

1. **Agree the window.** The stop's start and end, and who is the zone operator for each zone. No
   step of another window (a release, the zone window) runs while the zones are stopped or starting.
2. **Run [the TRAIN renewal](#the-train-renewal)** with `<phase>` `before`, right before the stop, so that the stop starts with
   the most time left.
3. **Record what the start is compared with**, outside the repository, since it holds addresses:
   - each zone's `kube-system` namespace UID;
   - the addresses of the LoadBalancer Services: each zone's `ztd-atls-gateway-ingress`, zone B's
     `ztd-edge` where it still has one, the OCM wallet's edge in `ztd-wallet`, the zone manager's DNS
     Service and the TSPA's public entry.
     The trust zone's own DNS records were written with the DNS address at the zone manager's first
     start, and the gateways' values hold the peer's address
     ([B → A on the zones](osc.md#b-a-on-the-zones)). A DNS address that changes means a new trust
     zone with new keys (`deployment/helm/train-zone-manager/README.md`), and a gateway address that
     changes means upgrading the gateways that name it: each is a repair, not a check;
   - `helm list -A` of each zone, with the revisions;
   - the expiry of the DNS signatures (`verify.sh`'s record in `<dir>/before`) and of the trust list's
     credential (`<dir>/before/trust-list-vc-expiry.txt`);
   - the remaining time of the OpenBao tokens, which no script reads. Each is counted from its last
     renewal that succeeded, not from the stop and not from Helm's `UPDATED` column, which a failed
     upgrade changes too.
     - The verification token ends 768 h after the verification hook's last renewal. The hook's Job
       `ztd-verify-openbao` is kept until the next run replaces it
       (`deployment/helm/ztd-openbao/templates/verify-hook.yaml`): its log holds the renewal, and
       its start is when it ran.

       ```bash
       kubectl --context <context> -n ztd-mgmt logs job/ztd-verify-openbao -c verify | grep -F 'ok   verification token renewed' &&
         date_or_fail "$(kubectl --context <context> -n ztd-mgmt get job ztd-verify-openbao -o jsonpath='{.status.startTime}')"
       ```

       Without that line the last run did not renew the token, and the time left is not known.
     - The wallet's token ends 768 h after the renewal CronJob's last success:

       ```bash
       date_or_fail "$(kubectl --context zerotrust-b -n ztd-mgmt get cronjob ocm-wallet-renew -o jsonpath='{.status.lastSuccessfulTime}')"
       ```

     - The W-Stack tokens end 768 h after their install. The repository gives no read of that
       time: it is the one recorded by whoever installed them.

     A token that would end before the stop does, with its margin, is renewed first where it can
     be: the verification token by an upgrade of `ztd-openbao` with the release's own chart and
     values, since the verification hook renews it on every upgrade ([Secrets](../secrets.md)),
     checked by the hook's log as above. The W-Stack tokens cannot be renewed, so they limit the
     stop;
   - the end of validity of each zone's attestation material:

     ```bash
     date_or_fail "$(kubectl --context <context> -n ztd-mgmt get secret cmcd-material -o jsonpath='{.metadata.annotations.ztd\.facis\.io/metadata-not-after}')"
     ```

4. **Check that the realm the Keycloak of `ztd-train` imports at start holds what the running server
   has.** That Keycloak has no volume and no external database (read on zone B on 28 December 2026):
   a change made by hand on the running server and missing from the realm it imports is lost at the
   restart.
5. **Check the TRAIN reads pass now**, so that a failure after the start is known to be new. Each
   zone gets its own directory, since the read replaces the files of a directory it is given:

   ```bash
   KUBE_CONTEXT=zerotrust-b ZONE=b scripts/train-resolve/zone-read.sh --out <dir>/before/zone-b
   KUBE_CONTEXT=zerotrust-a ZONE=a scripts/train-resolve/zone-read.sh --out <dir>/before/zone-a
   ```

6. **Do not stop at 00:05 UTC**, when the daily re-sign runs.

Nothing in the repository needs the workloads stopped in a given order before the cluster stops.

## After the start

Check in the order the zone is installed ([The zone layout](osc.md#2-the-zone-layout)): each layer
needs the one before it. Do zone B first, because zone A's TRAIN checks read zone B's trust list.

1. **The cluster.** All nodes `Ready`, and the `kube-system` UID and the LoadBalancer addresses equal
   to the ones recorded.
2. **SPIRE.** The server and an agent on every node are ready, and the agents are attested again:

   ```bash
   kubectl --context <context> -n spire-system exec spire-server-0 -c spire-server -- /opt/spire/bin/spire-server agent list
   ```

   A meshed pod in `Init:1/2` or `ContainerCreating` is waiting for SPIRE or istiod
   ([Troubleshooting](../troubleshooting.md)).
3. **Istio.** istiod and the CNI DaemonSet ready. On the zones the proxies take their certificates
   from SPIRE, not from istiod.
4. **OpenBao.** `ztd-openbao-0` is `Running` but not ready: it is sealed. `unseal.sh` uses the
   current context. Each command runs only if the one before it passed: a failed `use-context`
   leaves the previous zone current, and the script would unseal that one. The UID is the one
   recorded before the stop:

   ```bash
   kubectl config use-context <context> &&
     [ "$(kubectl get namespace kube-system -o jsonpath='{.metadata.uid}')" = "<kube-system UID>" ] &&
     scripts/secrets/unseal.sh &&
     kubectl -n ztd-mgmt exec ztd-openbao-0 -c openbao -- bao status ||
     echo "stopped: wrong zone, or OpenBao is still sealed" >&2
   ```

   `bao status` shows `Sealed false`.

   The connector and the token store log in again on their own, and their pods become ready without
   a restart ([Kubernetes auth](../secrets.md#kubernetes-auth)). For the verification service a
   refused login fails its start or the one outcome, not its readiness, so a verification service
   that started while OpenBao was sealed is checked by its logs. The OCM wallet reads its token at
   start, so its pods need no restart unless the token was issued again.
5. **TRAIN, on zone B.** The zone manager's readiness checks that it serves the zone, not that the
   signatures are fresh. Run [the TRAIN renewal](#the-train-renewal) with `<phase>` `after` (its
   writer log once the writer is ready, below), then check the did-configuration the TSPA issued at
   start. It is not recorded before the stop, since the TSPA issues it again at every start:

   ```bash
   curl -sS --fail https://tspa.facis.cloud/.well-known/did-configuration.json > <dir>/after/did-configuration.json &&
     date_or_fail "$(jq -r '[.. | objects | .issuanceDate? | strings] | min // empty' <dir>/after/did-configuration.json)" &&
     date_or_fail "$(jq -r '[.. | objects | .expirationDate? | strings] | min // empty' <dir>/after/did-configuration.json)"
   ```

   The issuance is later than the start, and the expiry 30 days after it. An issuance from before
   the stop means the TSPA did not issue it again.

   The TRAIN writer is ready only after a pass that held its Lease
   (`deployment/helm/train-writer/templates/deployment.yaml`, `scripts/train-writer/README.md`). A
   writer that exits with status 3 has lost its history, because more than 200 commits were merged
   while it was stopped or the branch was force-pushed. It needs the operator recovery in
   `scripts/train-writer/README.md`.
6. **The TRAIN reads**, zone B first, then zone A, as before the stop:

   ```bash
   KUBE_CONTEXT=zerotrust-b ZONE=b scripts/train-resolve/zone-read.sh --out <dir>/after/zone-b
   KUBE_CONTEXT=zerotrust-a ZONE=a scripts/train-resolve/zone-read.sh --out <dir>/after/zone-a
   ```

7. **The gateways.** The attested gateway's startup check fails closed (exit 2 or 3), and its
   `/healthz` opens only after the check passes ([aTLS gateway](../atls-gateway.md)). Attestation
   material past its end of validity fails it, and a restart does not renew it: that needs a new
   release. The check of a gateway's own measurement in TRAIN at start does not run on the zones
   yet: the images the zone files pin predate it ([Publishing to TRAIN](../train-publish.md)).
8. **Admission.** The image verifier's cache is empty after a start. Its first answers can come
   too late, and a pod creation in a namespace under the admission label is refused with
   `ADM-PROVIDER-DOWN`. The controllers try again within seconds. A `helm upgrade` refused this
   way is run again.
9. **The read-only checks** of each zone, with `--zone zone-a` or `--zone zone-b`:

   ```bash
   KUBE_CONTEXT=<context> EXPECTED_CLUSTER_UID=<kube-system UID> \
     scripts/verify-zone-dependencies/check.sh --manifest <manifest dir> --tag <release tag> --zone <zone-a|zone-b>
   ```

   Zone A adds the `--known` options of `scripts/verify-zone-dependencies/README.md`. After the
   first call from zone A to zone B has gone over the attested channel, the channel's record at both
   ends:

   ```bash
   ZONE_A_CONTEXT=zerotrust-a ZONE_B_CONTEXT=zerotrust-b scripts/verify-atls-gateway/zone-record.sh --out <dir>/after/channel
   ```

   It passes only on a channel recorded as established at both ends, and the gateways' pods are new,
   so before that call it fails.

**Do not** use the following as checks after a start. Each one changes the zone:

- `scripts/install-zone/install.sh install`. It upgrades releases back to the committed values and
  replaces changes made at install time (`scripts/install-zone/README.md`).
- `verify-mesh-identity`, which uninstalls the zone.
- `verify-observability`, which stops the SPIRE server, an agent and a node collector, and then
  restores them.
- An uninstall of any release. A LoadBalancer address does not survive one on this cloud.

## The rehearsal on zone B

Before any stop of the zones, however short, zone B is stopped and started once with this page.
The rehearsal records the time each step took, and these points:

- that the nodes, the volumes and the LoadBalancer addresses come back the same;
- that OpenBao comes back sealed with its data, and is ready after `unseal.sh`;
- that the zone's tokens keep their remaining lifetime across the stop;
- that the TRAIN renewal and the writer's cycle pass;
- that zone A's TRAIN read passes against zone B afterwards;
- that it ends with a new call from zone A to zone B answered 200, the A → B call of
  [The attested channel between the zones](osc.md#the-attested-channel-between-the-zones).

A rehearsal shorter than 4 hours does not show what happens once the SVIDs have expired, and one
shorter than 24 hours does not show SPIRE's CA after it has expired. Neither does it show a lapsed
DNS signature, trust-list credential or attestation material. Those are covered only by the
renewals and the records above.

## Not stated in the repository

- Whether the provider's stop keeps the nodes, the volumes and the LoadBalancer addresses. Only an
  uninstall is described ([B → A on the zones](osc.md#b-a-on-the-zones)).
- What SPIRE does after a stop longer than the SVIDs' 4 hours or the CA's 24 hours: the SPIRE outage
  proofs ran for minutes, on kind. Whether the current SPIRE values still give a 24 hour CA.
- Whether OpenBao counts token lifetimes while the server is stopped.
- A script that reads the remaining time of a zone's OpenBao tokens.
- A start order for the workloads. The controllers start them as they come; the checks above follow
  the install order.
