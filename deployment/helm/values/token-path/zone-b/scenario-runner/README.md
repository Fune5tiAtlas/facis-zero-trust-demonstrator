# The scenario runner in zone B

The settings that let the scenario-hook runner ([`docs/scenario-hooks.md`](../../../../../../docs/scenario-hooks.md))
drive zone B's token path. Nothing here is installed, and the zone file
does not declare the runner: a `scenarioHooks` block there makes `provision-revocation.sh` create its objects.
They are applied in the runner's own window.

| File | Applied to | What it adds |
|---|---|---|
| `zone-values.yaml` | the zone file, as `ZONE_VALUES_EXTRA` of `install.sh` (with the day's digest and ORCE's range merged in) | the runner in `ztd-m3-b`; the status list's writer and reader; the credential's rotation endpoint |
| `ztd-token-store.yaml` | `ztd-token-store`, after its presentation values (in their own PR) | the runner as the one caller of `/internal/retire`, `/internal/acquire` and `/internal/present`; needs a build that has `/internal/present` |
| `application-reset.yaml` | `ztd-participant` and `ztd-resource` | `POST /reset` for the runner alone, and its `GET /state` (the gateways keep theirs on the Participant) |
| `rules.yaml` | `kubectl apply` | the hand-made rules of the slice: the two gateways kept off `/reset`, the runner's `POST /demo`, its database |

- **The gateways and `/reset`.** ALLOW rules add up, so `resetCallers` alone does not close `/reset` where
  another rule admits every path: `rules.yaml` takes it from both gateways. Those two rules are in force on
  zone B since 2 January 2027; the other rules are not applied.
- **The route.** The journey reads its report on `report-read`, whose outcomes are still the fixture
  signer's. Until that route presents the seeded credential, the
  runner refuses the probe's outcome (an issuer it does not trust).
- **Before it is applied**, the live lists are compared with these files (`ztd-token-store`'s
  `networkPolicy.ingressFrom`, the two Participant rules), since a list in a values file replaces the
  release's. They were read on 2 January 2027.
- **The database's rules come first.** The two `ztd-postgres-scenario-hooks` rules only add the runner. If
  `ztd-postgres` had no ALLOW rule or no NetworkPolicy of its own, each would admit the runner alone and cut
  the connector and the token store off. So both of these must list those clients before `rules.yaml` is
  applied (they did on 2 January 2027):
  `kubectl -n ztd-m3-b get authorizationpolicy/ztd-postgres-identities networkpolicy/ztd-postgres -o yaml`.
- **Back-out.** `helm rollback` of the releases and the recorded Participant rules; the runner's two
  database rules and `ztd-participant-scenario-hooks` are deleted.

`scripts/verify-scenario-hooks/verify.sh --zone b` runs these files on a kind cluster.
