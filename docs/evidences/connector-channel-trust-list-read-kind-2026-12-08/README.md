# Zone A's trust-list read through the attested channel, both directions, on kind

Run of 2026-12-08, 11:18 to 12:24 UTC, on a workstation: two kind clusters (`kindest/node` v1.35.8, one
control-plane and one worker each, Cilium with `cni.exclusive=false`), set up by
`scripts/verify-connector-channel/kind.sh` on top of the two zones of `scripts/verify-atls-gateway/`
(participant zones through `scripts/install-zone`, both attested roles under the one service account
`atls-gateway`); Envoy v1.36.10; images built from the working tree for `linux/amd64`. Commit `5752dfb7`,
tree clean (`*/environment.json`). The commits between it and this record change none of what the run
exercised but the redaction of its records (`3b735e00`, below), and add the certificate check and the
documents. The attested gateway's own thirty-one checks first (`atls-gateway/verdict.txt`), A → B's eight
checks (11:32 to 11:36 UTC), B → A's set-up and its twenty checks (11:38 to 11:56), the list-off
measurement, then the plane-separation proof on zone A.

Reproduce:

```
ZTD_EVIDENCE_DIR=<an empty directory outside the repository> scripts/verify-connector-channel/kind.sh
```

## What changed from the record of 7 Dec

[connector-channel-kind-2026-12-07](../connector-channel-kind-2026-12-07/README.md) had zone A's entry read
the trust list by one address lane to zone B's node. Here zone A's entry has no lane out of its cluster:

| Part | Where | What |
|---|---|---|
| Zone A's entry | `ztd-data`, `ztd-edge` | the allow list on, `ingress.peerAllowList.proxy` `http://ztd-connector-gateway:8081`, its one lane a selector to the zone gateway on 8081, refresh 1 minute |
| Zone A's zone gateway | `ztd-data`, `ztd-connector-gateway` | the tunnel port 8081 (`egress.tunnel`), one authority `tspa-public.kind.invalid:30444`, its caller zone A's entry; TLS 1.3 only to zone B's entry |
| Zone B's entry | `ztd-m3-b`, `ztd-edge` | the tunnel's end (`ingress.tunnel`): a `CONNECT` for that authority from a listed zone gateway goes to the Service `ztd-train/tspa-public`; TLS 1.3 only from the zone gateways |
| Name resolution | zone B only | zone B's CoreDNS resolves the public entry's name to the stand-in's `ClusterIP`; zone A's cluster does not resolve it |
| Public entry stand-in | zone B, `ztd-train` | as before, with an access record per request (direct peer, method, path, status, TLS version) |
| Refusals' stand-ins | zone B, `ztd-train`, `tspa-refusals` | one listener capped at TLS 1.2 (`tspa-tls12`), one serving the run's VC re-signed with an `http://` list location (`tspa-http-list`, `scripts/verify-connector-channel/vcsign`) |

## Result

`atls-gateway/verdict.txt`: thirty-one checks passed. `a-b/verdict.txt`: all eight passed. `b-a/verdict.txt`:
all twenty passed. The checks this change adds or changes (`b-a/calls.txt` holds each one's detail):

- **`records-per-hop`, TLS 1.3 on the gateway hop**, in both directions and for the read: `gateway-hop-tls`
  lines of `a-b/calls.txt` and `b-a/calls.txt` (zone gateway `TLSv1.3`, entry `TLSv1.3`), and the
  `trust-list-read-tls` line of `b-a/calls.txt` (the same, for the tunnel).
- **`trust-list-through-channel`**: over 75 s, zone A's reader recorded `verified`; zone A's zone gateway
  recorded the tunnel (`role` `tunnel:zone-b`, `CONNECT`, the public entry's authority, 200, `TLSv1.3`) and
  zone B's entry its end (200, `TLSv1.3`); the channel `49214b62…` was `established` at zone A's egress and
  zone B's ingress; the stand-in was read from zone B's entry pod alone (and the TSPA's, which reads its
  list back); a B → A call was `allowed`. **`-detects`**: with the tunnel route removed from zone B's entry,
  the same check failed (no verified read, zone A's tunnel answered 404, B → A 503), and with the route
  restored the read was verified again.
- **`entry-no-lane-out`**: a pod with zone A's entry's account and labels got no answer from the stand-in by
  its address on zone B's node (curl exit 35, its nonce not in the stand-in's log); through the tunnel port
  it got 200, logged; the host reached the same address; zone A's live `ztd-edge*` policies
  (`ztd-edge-entry`, `ztd-edge-trust-list`, `ztd-edge-upstream`) name no address.
- **`public-entry-limits`**: through the tunnel, with the listed certificate presented at zone B's entry,
  another path (`/tspa-service/api/docs`) and a `POST` of the VC's path were answered 404 and recorded by
  the stand-in.
- **`trust-list-refusals`**: another authority at zone A's tunnel port, 404 `NR` there; another authority
  sent straight to zone B's entry with zone A's listed certificate, 404 `NR` there while the allow list
  recorded `allowed` for `did:web:connector-a.facis-ztd.local` (the public entry's authority, the control,
  200); a reader refused the `http://` list location (`trust-list fetch`, `refused`, "fetches https only")
  and the TLS 1.2 stand-in (`remote error: tls: protocol version not supported`), which answered a TLS 1.2
  client 200 and no TLS 1.3 one.
- **`read-fails-channel-down`**: zone B's attested ingress scaled to zero; zone A's reader recorded
  `failed` with `held_until` `none` (cause "trust-list VC: unreachable", the fetch's "Service
  Unavailable"); zone A's entry answered 503 `CHAN-TRUST-UNREACHABLE`; zone B's entry ended no tunnel and
  only its own pod read the stand-in; restored, the read was verified again, B → A and A → B 200.
- **`other-role-unchanged`**: the role pods and generations as at the baseline, four A → B calls answered,
  no new decision at zone A's egress once the reader's two channels (two reads) are left out, none at zone
  B's ingress. **`other-role-unchanged-detects`**: from a baseline taken after the other checks, unchanged
  first; then the zone gateway's pod replaced (one new decision at zone A's egress besides the reader's)
  and zone B's ingress pod replaced (another UID), both reported.

The reads: 28 verified by zone A's reader in the run, 0.10 to 0.78 s each (median 0.16 s), a new channel
each time (`other-role-unchanged` counted two channels for two reads; `b-a/decisions-allow-list.jsonl`, `msg`
`trust-list refresh`); 42 tunnel records at
zone A's zone gateway (`b-a/records-tunnel-zone-a.jsonl`: 32 answered 200, 5 answered 404 while the route
was removed, 4 answered 503 while the channel was down, 1 refused authority) and 21 tunnel ends at zone B's
entry (`b-a/records-tunnel-end-zone-b.jsonl`).

**`entry-open-without-list`**, a measurement (`b-a/entry-open-without-list.txt`): zone A's entry upgraded
with the allow list off answered 200 to a pod with the shared account `atls-gateway`, the egress role's
labels and no client certificate; with the list on again the same call got no answer (curl exit 56: the
TLS handshake ends without a client certificate). This measures the case the record of 7 Dec stated from
the chart only ([the two roles of one namespace](../../atls-gateway.md#the-two-roles-of-one-namespace)).

`plane-separation-a/verdict.txt`: `role-rows` passed, as on 7 Dec; that proof recorded seven failures among
its other rows, the same rows as on 7 Dec, which concern the attested gateway's design before this
composition and are not checks of this record.

The records: `*/verdict.txt`, `*/environment.json`, `*/calls.txt`, `*/records-*.jsonl` and
`*/decisions-*.jsonl` per direction, `b-a/baseline.json`, `b-a/entry-open-without-list.txt`,
`atls-gateway/verdict.txt` and `plane-separation-a/`. Cluster, pod and node addresses are written as
placeholders. Finding: the run's redaction replaced the address of zone B's entry pod at the end of the run
also where it was the prefix of the longer address of the pod before it, so `<zone-b-entry-pod>3` in
`b-a/` stands for that earlier pod; no address is left in the records, and the checks compared the
addresses themselves. `3b735e00` replaces whole addresses only. The second `trust-list-read-tls` line of
`b-a/calls.txt` (`none`) is the `-detects` window, with the route removed.

## Limits

- The gateway and the connector are built from the tree, not pulled by the zones' digests.
- The public entry is a stand-in under a name of the `.invalid` domain, with a certificate of the run's CA,
  on its node port rather than 443; the refusals of an `http://` location and of TLS 1.2 are made by a
  reader pod beside the stand-ins, not by zone A's entry through the channel.
- Zone A's reader runs every minute here; the zones keep the chart's 5 minutes.
- Two zones on one workstation over kind's Docker network, the zones' evidence the two-zone proof's mock
  evidence, the CAs the run's own (not the two CAs of [the channel's certificates](../../channel-certificates.md)).
- The composition is not installed on the zones.
