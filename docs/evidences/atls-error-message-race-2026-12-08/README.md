# The error message when the response and the handshake-complete message race (2026-12-08)

Limitation N5 of the attestation component, observed on the wire. When the peer's response carries an
error, CMC v0.9.15 returns from the exchange without waiting for its own response to be sent
(`attestedtls/attestation.go:188-190`; the wait is at line 196). It then writes its handshake-complete
message (`attestation.go:240`) while the goroutine of `attestation.go:174-178` may still be writing the
response. Each message is written as two writes, the length and the payload (`attestedtls/backend.go:28-52`,
the writes at lines 34 and 43). The peer can therefore receive the two messages in order, swapped,
interleaved, or without the response when the end closes first.

`TestErrorMessageResponseRace` (`internal/atls/response_race_test.go`) drives that path with a hand-made
peer that sends its request and at once a response with an error, without reading first, as a CMC peer
whose own attester fails does (`attestation.go:159-178`). It reads the first frame as CMC reads the
response, answers with a handshake-complete message stating its failure, reads the second frame, writes
application bytes and reads on until the end of the stream. It keeps every byte the real end sent after
the peer's response, and checks that those bytes are exactly the end's own response and
handshake-complete message: each length before its payload, the four writes in any order, the response
possibly absent or cut after its length by the end's close, and no byte beyond.
`TestRaceStreamAccounting` shows that this check refuses application bytes, a message cut short and
bytes that are not a message. The order of the messages is not pinned; each run logs its outcome
(`RACE` lines).

This is one run. The counts depend on scheduling and the race detector and differ from run to run; they
show which outcomes occur, not how often they occur in production.

The earlier form of commit `f6b83bec`, before the rebase (tree clean), a Linux amd64 workstation, Go in Docker (`golang:1.27.0`,
`go1.27.0 linux/amd64`), limited to 2 CPUs, CMC v0.9.15 through each zone's stand-in `cmcd` over gRPC,
loopback addresses, `HandshakeTimeout` 3 s. From 2026-12-08T16:37:53Z to 16:38:57Z; load average 22.2
when it started and 18.8 when it ended, on 6 CPUs. No cluster was created or touched.

**Rebase.** This run was made before the branch was rebased onto its final base, on the earlier form of commit `f6b83bec` (same subject and patch, then a different hash). The files the run depends on, `go.mod`, `go.sum`, `internal/atls` and the packages its tests import (`internal/connectorgateway`, `internal/trainresolve`, `internal/jose`, `internal/policyhook`, `internal/trustlist`), are identical in the two forms: `git diff` of those paths between them prints nothing.

```bash
go test -p 2 -race -count=300 -v -run '^TestErrorMessageResponseRace$' ./internal/atls
```

## Result

`ok`, 900 of 900 subtests passed, none failed.

Outcome as the peer reads the frames:

| Real end | in order | swapped | no response | interleaved | no complete | nothing |
|---|---|---|---|---|---|---|
| listener, mutual mode | 25 | 244 | 26 | 5 | 0 | 0 |
| dialer, mutual mode | 30 | 234 | 26 | 10 | 0 | 0 |
| listener, `ModeClient` | 45 | 247 | 4 | 4 | 0 | 0 |

What the stream held, whatever the order:

| Real end | handshake-complete message whole | response whole | response cut after its length | response absent |
|---|---|---|---|---|
| listener, mutual mode | 300 | 269 | 5 | 26 |
| dialer, mutual mode | 300 | 266 | 8 | 26 |
| listener, `ModeClient` | 300 | 295 | 1 | 4 |

In every run the real end refused `ErrNotAttested` and returned no channel. Every byte it sent after the
peer's response was its own response and handshake-complete message, so it sent nothing back for the
application bytes. It closed the connection at most 10.3 ms (listener, mutual), 13.3 ms (dialer,
mutual) and 5.5 ms (listener, `ModeClient`) after the peer's last message. In every run the
handshake-complete message was sent whole.

- **in order:** the response, then the handshake-complete message with `success` false and an error.
- **swapped:** the handshake-complete message first. A CMC peer reads it as the response; its `error`
  field is then taken as the response's error, so the text reaches the peer through the wrong message.
- **no response:** the handshake-complete message only, then the end of the stream. The end closed before
  its goroutine wrote the response, or after the response's length alone. A CMC peer reads it as the
  response, as when swapped.
- **interleaved:** a frame that is neither message: a length read from the middle of a body, because the
  four writes alternated. A CMC peer then reads a wrong length (`backend.go:66`) and may wait for bytes
  that never come; it does not receive the error message.
- **no complete**, **nothing:** the response alone, or no message at all. Neither occurred.

The `ModeClient` listener races the same way: its response is empty, it is written by the same
goroutine, and the handshake-complete message overtakes it. In its swapped case the frame read in the
handshake-complete message's place is the empty response, with neither `success` nor an error. That is
the loss seen with a dialer whose own attester is down (`TestErrorMessageOwnAttesterDown`, the dialer
refusing `ErrPeerAborted`): the same race, not a separate limitation of the one-sided modes.

## How it is classified

- **in order:** the error message is received as one; no departure.
- **swapped**, **no response**, **interleaved**: the error message was sent, whole, and the peer did not
  receive it as the error message (read as the response, or not read as a message). This departs from
  "error messages are correctly received". It was found after the approval of 8 December 2026 and is to
  be confirmed with the deviation text, in the mutual mode and at the `ModeClient` listener alike.
- **no complete**, **nothing:** the error message not sent. Neither occurred here. An error message that
  is sometimes not sent is within the deviation approved on 8 December 2026.

## A peer that cannot read on

The test peer answers after the first frame, so the end always gets its message and closes at once. A
peer that took a length from a body and waits for the rest sends nothing; the end then closes at its
`HandshakeTimeout` (default 10 s), the bound against a silent peer. The test accepts
`ErrHandshakeTimeout` for that reason; this run did not show it.

## Output

The `RACE` lines, counted (`grep -oE` on the `-v` output, then `sort | uniq -c`):

```text
     25 RACE listener, mutual | in order | refused ErrNotAttested
    244 RACE listener, mutual | swapped | refused ErrNotAttested
     26 RACE listener, mutual | no response | refused ErrNotAttested
      5 RACE listener, mutual | interleaved | refused ErrNotAttested
     30 RACE dialer, mutual | in order | refused ErrNotAttested
    234 RACE dialer, mutual | swapped | refused ErrNotAttested
     26 RACE dialer, mutual | no response | refused ErrNotAttested
     10 RACE dialer, mutual | interleaved | refused ErrNotAttested
     45 RACE listener, ModeClient | in order | refused ErrNotAttested
    247 RACE listener, ModeClient | swapped | refused ErrNotAttested
      4 RACE listener, ModeClient | no response | refused ErrNotAttested
      4 RACE listener, ModeClient | interleaved | refused ErrNotAttested
    269 RACE listener, mutual | stream: response whole, complete true
      5 RACE listener, mutual | stream: response cut, complete true
     26 RACE listener, mutual | stream: response absent, complete true
    266 RACE dialer, mutual | stream: response whole, complete true
      8 RACE dialer, mutual | stream: response cut, complete true
     26 RACE dialer, mutual | stream: response absent, complete true
    295 RACE listener, ModeClient | stream: response whole, complete true
      1 RACE listener, ModeClient | stream: response cut, complete true
      4 RACE listener, ModeClient | stream: response absent, complete true
```

Three lines as written:

```text
response_race_test.go:298: RACE listener, mutual | no response | refused ErrNotAttested | closed 600µs after the peer's last message | stream: response absent, complete true
response_race_test.go:323: RACE dialer, mutual | swapped | refused ErrNotAttested | closed 3.3ms after the peer's last message | stream: response whole, complete true
response_race_test.go:338: RACE listener, ModeClient | swapped | refused ErrNotAttested | closed 500µs after the peer's last message | stream: response whole, complete true
```
