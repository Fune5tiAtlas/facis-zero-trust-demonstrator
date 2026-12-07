# verify-connector-channel

The proof of the Connector's zone gateway inside the attested channel, A → B then B → A, on two kind zones
([Through the attested channel](../../docs/architecture.md#through-the-attested-channel),
[Interface for the routing](../../docs/atls-gateway.md#interface-for-the-routing)). One request of a zone A
caller crosses six hops: the zone gateway in its channel mode, the attested egress of its namespace, the
mutually attested channel, zone B's attested ingress, the entry `ztd-edge` behind the channel with the TRAIN
allow list on, and the Participant. B → A then crosses the same six hops the other way, on the same two zones,
also with the allow list: zone B's caller, zone B's zone gateway and attested egress, the channel, zone A's attested
ingress, zone A's entry and a stand-in Participant. Both entries read the trust list from a read-only stand-in of
TRAIN's public entry, reached by one name, as on the zones.

```bash
ZTD_EVIDENCE_DIR=<an empty directory outside the repository> scripts/verify-connector-channel/kind.sh
```

One run proves both directions. An earlier B → A run of this proof, one direction per run with the mode
`DIRECTION=b-a` and zone A's entry in `ztd-m3-a`, is recorded as run at its own commit `86086231`
([connector-channel-b2a-kind-2026-12-04](../../docs/evidences/connector-channel-b2a-kind-2026-12-04/README.md));
`kind.sh` no longer has that mode.

`kind.sh` sets the composition up, A → B first, and runs `verify.sh` on each direction:

1. the two zones of `scripts/verify-atls-gateway/verify.sh --kind` (its own checks must pass first), run
   with `KEEP=1` into `<run>/atls-gateway`: kind clusters with Cilium, the participant zone's releases,
   each zone's evidence, cmcd and the attested gateway;
2. the connector (`admit-peers`) and TSPA images, built from the working tree into that run's registry;
3. zone B: the M3 namespace `ztd-m3-b` (`scripts/verify-connector-routing/fixtures/m3-namespace.yaml`, with
   its stand-in Participant), the attested gateway moved there through `scripts/install-zone` (ingress only,
   `ingress.upstream` the entry on 8443, `protocol: tls`; the umbrella's lanes to cmcd follow it), a trust
   list naming both zones' listed gateways, published by a TSPA of the run (namespace `ztd-train`: Keycloak's
   test realm, the TSPA) and read through `tspa-public`, a read-only Envoy stand-in of TRAIN's public entry:
   TLS 1.3 under a CA of the run, `GET` and `HEAD` of the list, its VC and the issuer's DID document, 404 for
   every other method or path. It is reached by one name and port, `tspa-public.kind.invalid:30444`, and the
   issuer is `did:web:tspa-public.kind.invalid%3A30444`: zone B's CoreDNS resolves the name to the stand-in's
   ClusterIP Service (port 30444, also its node port), zone A's to zone B's node (kind runs without Cilium's
   kube-proxy replacement, so a selector lane would not admit a call to a node address). The TSPA reads the
   list it publishes back from that name, trusting the run's CA through a truststore. Then `ztd-edge`
   (`ingress.behindChannel`, `ingress.peerAllowList`, its trust-list lane a selector to the stand-in's pods);
4. zone A: the attested gateway reduced to its egress, admitting the two zone gateways, and the zone
   gateways in the channel mode: `ztd-connector-gateway`, whose client certificate the list names, and
   `ztd-unlisted-gateway`, whose certificate (the same CA) it does not, each with
   `egress.channel.maxConnections: 60`, so the two stay below the attested egress's 128 connections;
5. `verify.sh --direction a-b`, into `<run>/a-b`;
6. B → A beside it, with the TRAIN allow list: zone A's entry `ztd-edge` in `ztd-data` (`ingress.behindChannel`,
   its server certificate under a zone A entry CA of the run, `ClusterIP`; `ingress.peerAllowList` with its
   trust-list lane one `ipBlock` /32 to zone B's node on 30444, the edge hop of the zones) with the fixture's stand-in Participant
   behind it; zone B's stand-in caller `ztd-backend` in `ztd-m3-b`, holding the listed zone gateway's client
   certificate (for `direct-caller-refused`); a baseline of the A → B roles (zone A's
   attested egress pods, zone B's attested ingress pods, A → B channels held open); one upgrade per zone adding
   zone A's attested ingress (node port 30443, `ingress.upstream` the entry on 8443, `protocol: tls`) and zone B's
   attested egress (its peer zone A's ingress, its callers the two zone gateways); zone B's two zone gateways in
   the channel mode, `ztd-connector-gateway` with the listed certificate and `ztd-unlisted-gateway` with the
   unlisted one, each with `egress.channel.maxConnections: 60`;
7. `verify.sh --direction b-a`, into `<run>/b-a`;
8. `scripts/verify-plane-separation/verify.sh` on zone A (context `kind-ztd-atls-a`, the run's zone file), into
   `<run>/plane-separation-a`: `role-rows` passes when each allowMatrix row of the attested gateway,
   `atls-gateway-to-cmcd` and `atls-gateway-to-tcr` (both roles use them), refuses its impostor, a pod with the
   row's labels under another account (mesh, 403), and its unlabelled caller, the shared account `atls-gateway`
   without the row's labels (network, dropped) (`plane-separation-a/roles.txt`); the rows do not tell the roles
   apart. The proof's other rows are recorded beside them and not counted here. That
   proof does not run in CI or without `istioctl`: the step is then recorded as not run. Then the clusters and
   the registry are removed (`KEEP=1` keeps them).

`verify.sh --direction a-b` runs the eight checks below without a direction. `--direction b-a` runs the same
eight the other way, and six checks of its own. Every probe that must reach an entry presents the listed
gateway's client certificate, so the refusal it measures is never the allow list's.

| Check | Passes when |
|---|---|
| `request-through-channel` | the caller's request through `ztd-connector-gateway` is answered 200 by the Participant, its body echoed |
| `records-per-hop` | the zone gateway's record carries `peer` (the entry's server name) and the local attested egress Service's address as `upstream`; both attested gateways recorded one channel (the same binding, `mutual_attestation`, TLS 1.3); the allow list recorded `allowed` for the listed peer; the entry recorded the request |
| `host-rewritten` | the Participant's sidecar received the request with Host rewritten to the upstream Service name (`ztd-participant.<namespace>.svc.cluster.local`), from the entry's identity: read through a Telemetry of the entry's namespace, for this check only, that logs the Participant's served requests with the mesh's `denial-log` provider |
| `allow-list-refuses` | through `ztd-unlisted-gateway` the entry answers 403 `CHAN-ZONE-UNKNOWN` with the `denied` decision: the allow list decides on the zone gateway's own certificate, inside the channel |
| `public-entry-read-only` | the public entry's stand-in, by its name on zone B's node under the run's CA, answers `GET` of the VC, the list and the DID document with 200, and 404 to `POST`, `PUT` and `DELETE` and to the TSPA's API paths |
| `entry-not-reachable` | `ztd-edge` is `ClusterIP` with no node port, the namespace's one exposed Service is the attested ingress, and a meshed workload of the entry's namespace (its proxy running) given a lane to the entry (both ends) and the listed zone gateway's client certificate, which the entry accepts through the channel, gets no answer and leaves no record at the entry: only the mesh's rule for the entry refuses it (widened to the namespace, the same probe is answered 200) |
| `no-lane-out` | no policy of the zone gateways names an address or selects their accounts out of the cluster, and a pod with the zone gateway's account and labels does not reach zone B's attested ingress (which records no new handshake) |
| `ingress-no-lane-out` (b-a) | beside zone B's attested gateway, a meshed pod with the shared account `atls-gateway` and the ingress role's labels (never Ready) gets no connection to zone A's attested ingress, which records no decision; the same pod with the egress role's labels, the control, reaches it and is recorded: the lane out (`ztd-atls-gateway-peer`) selects the account and the egress label, so the label alone tells the roles apart there |
| `direct-caller-refused` (b-a) | zone B's caller `ztd-backend`, calling the attested egress directly for zone A's entry, gets no answer and leaves no record there, and the layer that refuses it is measured with a probe pod that differs from it in its identity only (the zone gateway's account, `ztd-backend`'s labels, never Ready; both present the same listed client certificate, which zone A's entry asks for, and each call records that the caller held it): with `ztd-backend`'s own lanes the probe is refused too (the network refuses those labels); with a lane to the egress added at both ends the probe is answered 200 and recorded, and `ztd-backend` is still refused (the egress's mesh rule). Curl reads every refusal alike (exit 35, its own sidecar ends the connection), so the layer comes from the probe, not from the exit code. The probe's lanes and pod are removed before and after the check (what was found at the start is recorded), which fails when one is left or the listing that tells fails; `ztd-backend` is called by its pod's name, a Ready pod not terminating |
| `channel-recovers` | with the attested egress pod replaced, its channels cut, the next request is answered 200 without a caller error, over a new channel: a binding other than the first, `mutual_attestation`, recorded at both attested gateways |
| `other-role-unchanged` (b-a) | the B → A upgrades left zone A's attested egress pods and zone B's attested ingress pods as the baseline found them (same pod UIDs, same Deployment generation), and the A → B channels opened before them still carry A → B: four calls answered 200, no new decision at either attested gateway |
| `role-isolation` (b-a) | both roles' pods run under the shared account `atls-gateway` in both zones; beside zone B's entry in `ztd-m3-b`, which denies by default, a meshed pod with that account and the egress role's labels (never Ready, no probe lane, calling the entry by its ClusterIP with a listed client certificate) gets no answer and leaves no record there, and the same pod with the ingress role's labels and that role's own lanes, the control, is answered and recorded. The two differ in the label alone, which no mesh rule reads: the network drops the egress-labelled pod, and the entry's mesh rule admits the shared account. The same pair beside zone A's entry in `ztd-data` is recorded as the limit and not counted: the umbrella's `allow-intra-plane` opens that namespace to every pod of the plane, so no layer separates the roles there |
| `a-b-again` (b-a) | after everything B → A did, zone A's caller is answered 200 through the channel A → B |
| `other-role-unchanged-detects` (b-a, last) | the comparison of `other-role-unchanged`, run again, reports two changes: zone A's zone gateway pod replaced (its connections to the attested egress dropped, the role pods unchanged: new channels at zone A's egress), then zone B's attested ingress pod replaced (another UID) |

Each direction's directory, `a-b/` or `b-a/`, receives `verdict.txt`, `environment.json` (direction, commit,
dirty flag, versions, images), `calls.txt`, the records of each hop (`records-*.jsonl`, `decisions-*.jsonl`; cluster addresses written as the Service they
belong to, `<ztd-atls-gateway-egress>`, `<ztd-participant>`, or `<cluster-address>`, the peer's as `<peer>`), and the
zone files, release values and installer logs of its set-up (`b-a/baseline.json` too); the two-zone proof's own
run is under `atls-gateway/`. Exit status: the number of failed checks of both directions, plus one when `role-rows` fails, or 125 when the
set-up of either direction is refused or fails. It needs what
`scripts/verify-atls-gateway/verify.sh` needs, curl, network access for the images and Keycloak's test realm,
and room for two zones with the TRAIN stand-ins (several GiB of memory beyond the host's own load).

Limits: the zones' evidence is the two-zone proof's (mock evidence rendered from Git). The trust list is the
run's own, published by our TSPA image, not zone B's, and the public entry is a stand-in (Envoy, not the zones'
Caddy), on the stand-in's node port rather than 443; the two names resolve through a hosts entry in each kind
cluster's CoreDNS. Each entry's server name is its cluster-local name, a zone fact on the zones. `channel-recovers` cuts the
channel by replacing the caller zone's attested egress pod, not by letting the peer's evidence end: that the attested
gateway closes a channel at the end of the peer's evidence is tested in Go (`TestChannelExpires`,
`internal/connectorgateway`); the zone gateway's next request is observed here after the pod's cut only. `verify.sh` expects the
composition as `kind.sh` leaves it: re-run on zones kept from an earlier run (`KEEP=1`), the zone gateway's pooled
channel carries the first request, so `records-per-hop` and `channel-recovers` find no new channel and fail.
