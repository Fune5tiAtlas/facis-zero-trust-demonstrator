# The error message when the response and the handshake-complete message race (2026-12-08)

Limitation N5 of the attestation component, observed on the wire. When the peer's response carries an
error, CMC v0.9.15 returns from the exchange without waiting for its own response to be sent
(`attestedtls/attestation.go:186-188`; the wait is at line 192) and writes its handshake-complete
message (`attestation.go:240`) while the goroutine of `attestation.go:173-177` may still be writing the
response. Each message is written as two writes, the length and the payload (`attestedtls/backend.go:28-52`).
The peer can therefore receive the two messages in order, swapped, interleaved, or without the response
when the end closes first.

`TestErrorMessageResponseRace` (`internal/atls/response_race_test.go`) drives that path with a hand-made
peer that sends its request and at once a response with an error, without reading first, as a CMC peer
whose own attester fails does (`attestation.go:159-178`). It reads the first frame as CMC reads the
response, answers with a handshake-complete message stating its failure, reads the second frame, writes
application bytes and reads on. Each run logs its outcome (`RACE` lines).

Commit `a3bedcdc` (tree clean), a Linux amd64 workstation, Go in Docker (`golang:1.27.0`,
`go1.27.0 linux/amd64`), limited to 2 CPUs, CMC v0.9.15 through each zone's stand-in `cmcd` over gRPC,
loopback addresses, `HandshakeTimeout` 3 s. From 2026-12-08T16:05:17Z to 16:06:41Z; load average 31.1
when it started and 26.5 when it ended, on 6 CPUs. No cluster was created or touched.

```bash
go test -p 2 -race -count=300 -v -run '^TestErrorMessageResponseRace$' ./internal/atls
```

## Result

`ok`, 900 of 900 subtests passed, none failed.

| Real end | in order | swapped | response missing | interleaved | refused | closed after the peer's last message |
|---|---|---|---|---|---|---|
| listener, mutual mode | 36 | 230 | 28 | 6 | `ErrNotAttested`, 300 of 300 | at most 10.9 ms |
| dialer, mutual mode | 35 | 222 | 30 | 13 | `ErrNotAttested`, 300 of 300 | at most 11.8 ms |
| listener, `ModeClient` | 57 | 230 | 9 | 4 | `ErrNotAttested`, 300 of 300 | at most 7.8 ms |

- **in order:** the response, then the handshake-complete message with `success` false and an error.
- **swapped:** the handshake-complete message first. A CMC peer reads it as the response; its `error`
  field is then taken as the response's error, so the text reaches the peer through the wrong message.
- **response missing:** the handshake-complete message only; the end closed before its goroutine wrote
  the response.
- **interleaved:** a frame that is neither message: a length read from the middle of a body. A CMC peer
  then reads a wrong length and may wait for bytes that never come (`backend.go:66-74`); it does not
  receive the error message.

In every run the real end refused, returned no channel, sent nothing back for the application bytes and
closed the connection, at once after the peer's handshake-complete message. A peer that cannot read on,
because it waits for the rest of a length taken from a body, sends no such message. The real end then
closes at its `HandshakeTimeout` (default 10 s), the bound against a silent peer. These runs do not show
that case, because the test peer always answers. A run of the review on the dialer showed it:
`ErrHandshakeTimeout` at the deadline after interleaved frames.

The `ModeClient` listener races the same way: its response is empty, it is written by the same
goroutine, and the handshake-complete message overtakes it. That is the loss seen earlier with a
dialer whose own attester is down (`TestErrorMessageOwnAttesterDown`, the dialer refusing
`ErrPeerAborted`): the same race, not a separate limitation of the one-sided modes.

## What departs, and how it is classified

- **in order:** the error message is received as one; no departure.
- **swapped**, **response missing**, **interleaved**: the error message was sent, and the peer did not
  receive it as the error message (read as the response, or not read as a message). This is a
  departure from "error messages are correctly received", found after the approval of 8 December 2026,
  to be confirmed with the deviation text. In the `ModeClient` listener's swapped case the frame read
  in the handshake-complete message's place is the empty response, with neither `success` nor an
  error; it belongs here too.
- **nothing:** the peer receives no message at all. It occurred in none of the 900 runs; an error
  message that is sometimes not sent is within the deviation approved on 8 December 2026.

## Limits

- The counts depend on scheduling and the race detector; they show which outcomes occur, not how often
  they occur in production.
- The test peer answers after the first frame. A peer that reads both frames before answering waits
  longer in the interleaved case, up to the real end's `HandshakeTimeout`.
