# A release's images verified with the key its did:web document gives

Run of 2026-12-17, from 01:11:18 to 01:15:30 UTC, from a workstation, with read-only public requests.
The 28 images of release `v0.1.0-rc.5` verify with the public key read from the document that
`did:web:tspa.facis.cloud:ztd:release-keys` resolves to. No key of this repository was given to the
run.

ZT-11 asks for the trust anchor of the image signatures to be provided via did:web
([Trust anchor](../../ci-cd.md#trust-anchor-didweb)). Until now the release's images had been verified
with the key file committed here ([record of 11 December](../release-verified-2026-12-11/README.md)).
That shows the images are signed, and leaves open whether someone who has the DID and the published
release, and no key, reaches the same answer. This record is that path. The row stays `pending`: see
[Not shown here](#not-shown-here).

## What ran

From the repository's root, on the commit [`environment.json`](environment.json) names, with the
script of this folder, [`verify.sh`](verify.sh):

```bash
docs/evidences/release-images-did-web-2026-12-17/verify.sh did:web:tspa.facis.cloud:ztd:release-keys \
  docs/evidences/release-verified-2026-12-11/release-manifest.json \
  docs/evidences/release-verified-2026-12-11/release-manifest.json.sig <out dir>
```

The out dir must be new: the script refuses one that holds an earlier run. The manifest and its
signature are the copies committed with the record of 11 December. On the day of the run, the
published release still gave the same SHA-256 for both files.

## What it found

The verdict, whole, is in [`verdict.txt`](verdict.txt):

| Stage | Result |
|---|---|
| `resolve` | `https://tspa.facis.cloud/ztd/release-keys/did.json` answers with the document of that DID: 721 bytes ([served.json](served.json)) |
| `key` | the document holds one assertion key, EC P-256 ([resolved-key.pub](resolved-key.pub)). `cmd/didweb`, given that key back, writes the same document byte for byte |
| `manifest` | the manifest's signature verifies under that key. The signed manifest names this DID as its trust anchor and this document's SHA-256 as its `did.json` |
| `images` | 28 of 28, by digest, pass `cmd/imageverify` with that key ([images.txt](images.txt)) |
| `control` | 28 of 28 are refused as `ADM-UNSIGNED` with a key made for the run ([control-other-key.txt](control-other-key.txt)) |

`cmd/imageverify` runs the admission provider's own code (`internal/cosignverify`). For each image it
wants a signature by the key, an SBOM and a mock attestation signed by the same key and bound to the
digest, and a single-platform `linux/amd64` image. The images were read without registry credentials.

The key read is the same file, byte for byte, as `docs/contracts/keys/interim-cosign.pub`. The
comparison was made after the run and is no part of it.

## What it refuses

Right after the run, the script was given three inputs it must not accept
([refusals.txt](refusals.txt)):

| Input | Where it stops |
|---|---|
| TSPA's own DID, on the same host | `key`: its key is Ed25519, not the EC P-256 an image signature is verified with |
| a DID of the same host with no document behind it | `resolve`: 404 |
| the manifest with one space added at its end | `manifest`: the signature does not verify |

## Not shown here

- **The client's key.** The document holds the interim key's public half. When a release is signed
  with the client's key and its document is served, the same command with that release's manifest and
  signature answers for it.
- **The DID over TRAIN.** The framework's trust list does not name this DID yet, so the DID was given
  to the run by hand; nothing here says that TRAIN vouches for it.
- **The refusal at pod creation.** The control refuses the images in the same code the admission
  provider runs, but on a workstation. No cluster was asked.
- **How a zone gets its key.** The admission provider reads its key from its own configuration, not
  from this document.
- **Images that run.** This verifies what was published; which digests run on a zone is read on the
  zone.
- **A transparency log.** None is read.

## Files

| File | What |
|---|---|
| `verify.sh` | the script that ran |
| `verdict.txt`, `environment.json` | its result lines; the DID, the URL, the release, the commit, the times and the tools |
| `served.json`, `resolved-key.pub` | the document as received, and the key read from it |
| `images.txt` | one line per image with the resolved key |
| `control-other-key.txt` | one line per image with another key |
| `refusals.txt` | the three inputs refused |
