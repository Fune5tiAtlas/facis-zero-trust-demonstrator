# A second Participant on the token path, on kind

`verify.sh` installs the token path's slice on one meshed kind zone with two Participants. It uses
`scripts/install-token-path/install.sh` (install, prove, uninstall), the same scripts a zone's owner
runs, with `slice.json`'s `second_participant` block. Each Participant has its own ServiceAccount, its
own client registered by the install, and its own role and scope:

| Release | ServiceAccount | Client | Role | Scope | The store's route |
|---|---|---|---|---|---|
| `ztd-participant` | `ztd-participant` | `participant` | `viewer` | `report:summary` | `report-summary` |
| `ztd-participant-b` | `ztd-participant-b` | `participant-b` | `report-reader` | `report:read` | `report-read` |

```
scripts/verify-second-participant/verify.sh [--out DIR]       # default .dev/second-participant
ZONE_OUT=<dir> scripts/verify-second-participant/verify.sh --out <new dir>   # reuse a zone laid out with zone-extra.yaml, slice not installed
KEEP=1 scripts/verify-second-participant/verify.sh            # leave the cluster running
```

The zone is `scripts/verify-token-path-zone/verify.sh` with `TOKEN_PATH_STOP_AFTER_ZONE=1` and this
directory's `zone-extra.yaml`, where the guard admits `ztd-participant-b`
(`additionalParticipantServiceAccounts`, deployment/helm/guard). The script adds to the kind values:

- the second release's values file;
- the connector's callers and network policy for it, and the delegable scope `report:read`;
- the store's route `report-read` and its secret key;
- the scope map's role `report-reader`.

`prove` then runs every case of the slice, plus the second Participant's:

| Case | What it shows |
|---|---|
| S1 | It is ready with its own token. |
| S2 | Its call is answered with the full report; the first Participant's call gets the summary. |
| S3 | The resource's record names the store's client of the route `report-read`, not either Participant's own client. |
| S4 | The guard's allowed event names its SPIFFE identity, and the token's subject is its own client. |
| S5 | A client the connector never registered is refused at the challenge (401 `invalid_client`), and the connector's `/readyz` answers ready just before and just after the refusal. |

## Limits

- kind, not a zone: zone A's values name one Participant and are not changed.
- Both Participants use the slice's fixture outcome signer. Each presents a fixture outcome with its
  own role, not a credential from a wallet.
- The resource never sees a Participant's own client. The guard sends the request on with the store's
  token for the route of the caller's scope, so at the resource the second Participant shows up as
  the other route (S3).
