# The live journey from the browser, on two zones and on one (2 Jan 2027, kind)

An operator starts one run in the browser and sees its seven steps, from the Participant's registration to
the report. After a revocation the same run stops where the credential is presented. What the journey is:
[Demonstration scenarios](../../scenarios.md).

| | |
|---|---|
| Two zones | 2 Jan 2027, journey 00:56:23–01:07:55 UTC ([`timeline.txt`](two-zones/timeline.txt)); `scripts/verify-live-journey/two-zones.sh` |
| One zone | 2 Jan 2027, journey 01:34:10–01:43:02 UTC ([`timeline.txt`](one-zone/timeline.txt)); `ROUTE_JOURNEY=1 scripts/verify-revocation-route/verify.sh` |
| Tested SHA | `81d273a1`, clean tree, both runs from new clusters |
| Flow build | `d3df3ec7cf371e836b6c635db9b295d8ccae20574c9b15aa76b7815f27ed414b` ([`run.txt`](two-zones/run.txt)) |
| Where | kind clusters on a workstation, deleted afterwards. No zone and no IONOS object was touched. |
| Result | two zones: 22 of 22 journey checks ([`verdict.txt`](two-zones/verdict.txt)); one zone: 17 of 17 ([`verdict.txt`](one-zone/verdict.txt)); the proofs of the revocation route around them passed too ([two zones](two-zones/route-cases.md), [one zone](one-zone/route-cases.md)) |

## Two zones: the seven steps pass

Run `509a8cc6-3a85-47ed-968b-d3c1308dc4f5` ([`run.json`](two-zones/run.json), [screen](two-zones/run.png)).

- **The request.** Zone B's caller sent the report under the run's ID
  ([`peer-reports.jsonl`](two-zones/peer-reports.jsonl)); the ID is in zone B's gateway
  ([`b-gateway.jsonl`](two-zones/b-gateway.jsonl)) and at the protected resource
  ([`resource.jsonl`](two-zones/resource.jsonl)).
- **The channel.** Zone B's attested gateway was replaced just before, and the report opened its first
  channel. Both gateways recorded the same binding ([zone B](two-zones/b-channel.jsonl),
  [zone A](two-zones/a-channel.jsonl)); the event on the screen carries its SHA-256
  ([`channel-event.json`](two-zones/channel-event.json)).
- **The token.** The token acquired in the run, `87d4bcba…`, is the only one the store put on a call while the
  report was out ([`token.jsonl`](two-zones/token.jsonl)).
- **The decision.** The guard allowed the Participant's call; it was its only decision in that time
  ([`decision.json`](two-zones/decision.json)).

After the revocation, run `8173b3ee-a400-4827-8979-7a914b818e90` stopped at step 3 with `CRED-REVOKED`
([`run-revoked.json`](two-zones/run-revoked.json), [screen](two-zones/run-revoked.png)). No service saw a token or
report call of it and no channel was opened. One more report, sent after it, is in every log, so none of them had stopped before.

## One zone: step 5 is Unknown

One zone has no attested channel. Step 5 ends `Unknown`, the other six pass, and the run is shown as not
confirmed ([`run.json`](one-zone/run.json), [screen](one-zone/run.png)).

## Limits

- Zone B opens the channel and `guard-a` decides. The placement in the scenarios, where `gateway-a` opens it
  and `guard-b` decides, is not proved here.
- The hand-over of the report to zone B's caller is this proof's own (`report-from-peer.mjs`), not a product part.
- For the run the token store admits the guard on the route `participant-reader`, which here carries
  `report:summary` alone. Zone A's route carries `report:read`; this mapping is not for it.
- ORCE matches the channel and the decision by time, and looks for a refusal once more two seconds after both are seen.
- The trust the verification service uses is a fixture. Cluster addresses in these records are replaced by
  documentation addresses (203.0.113.0/24).
