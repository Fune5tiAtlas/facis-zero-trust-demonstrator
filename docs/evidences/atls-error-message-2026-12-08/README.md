# The attestation error message on the wire (2026-12-08)

What each end of the attested channel tells its peer when the attestation exchange fails (ZT-33), and
the cases in which CMC v0.9.15 sends no message, sends one the peer does not read as an error, or
leaves the connection open. The tests are in `internal/atls/error_message_test.go`; the cases and
what they show are described in
[The error message on the wire](../../attested-channel.md#the-error-message-on-the-wire).

Commit `9c310ef6` (tree clean), a Linux amd64 workstation, Go in Docker (`golang:1.27.0`,
`go1.27.0 linux/amd64`, image
`golang@sha256:4013ae0f9e7994f8535c58c811f8f863fbed38b72e0d51e6592156f758d66146`), limited to 2 CPUs,
CMC v0.9.15 through each zone's stand-in `cmcd` over gRPC. No cluster was created or touched.

```bash
go test -p 2 -count=1 -v -run 'TestErrorMessage|TestCMCFindingN6|TestCMCFindingN8' ./internal/atls
go test -p 2 -count=1 ./internal/atls/...
```

## Result

| Test | Shows | Result |
|---|---|---|
| `TestErrorMessageFromListener`, `TestErrorMessageFromDialer` | thirteen error cases at each end: a JSON handshake-complete message with `success` false and an error, a typed refusal, no channel, no byte after the message; the listener closes the connection | passed |
| `TestErrorMessageReceived` | an end told `success: false` after an exchange it accepted refuses `ErrNotAttested`; the listener closes | passed |
| `TestErrorMessageOwnAttesterDown` | an end whose attester is down states it in its response (error, no report); a peer refusing on it leaves no channel at either end | passed |
| `TestErrorMessageRelaysPeerText` | an `error` in the peer's response, and the version string of its request, come back in full in the handshake-complete message, past the 512-byte bound | passed (pins a departure) |
| `TestCMCFindingN6ErrorBeforeRequest` | a dialer whose attester is unreachable sends its handshake-complete message first; a real listener reads it as a request of mutual mode and produces a report for it | passed (pins N6) |
| `TestCMCFindingN8DialerKeepsConnection` | with garbage collection off, the server sees no close after `Dial` refused; a forced collection closes the connection | passed (pins N8) |
| `TestErrorMessageSilentCloses` | a handshake timeout, and a lifetime that ends before `Accept` after `success: true`: the connection closes with no message | passed (pins a departure) |

Every error message measured was shorter than the report of its handshake, or within 512 bytes where
the handshake had none: 166 to 207 bytes for the refusal of a request, 144 to 197 bytes after the
responses against reports of 4,705 to 8,245 bytes, 267 bytes for the response of an end whose
attester is down.

Two checks of the tests themselves, run once and not kept: a hand-made peer that writes a second
frame after its error message fails the nothing-follows check ("61 bytes followed the error
message"), and `TestErrorMessageRelaysPeerText` with its expectation inverted fails at all four
subtests.

## Output

```text
go version go1.27.0 linux/amd64
    error_message_test.go:344: error message 207 bytes, no report 0 bytes
    error_message_test.go:344: error message 206 bytes, no report 0 bytes
    error_message_test.go:344: error message 167 bytes, no report 0 bytes
    error_message_test.go:344: error message 166 bytes, no report 0 bytes
    error_message_test.go:344: error message 197 bytes, the end's own report 4705 bytes
    error_message_test.go:344: error message 197 bytes, the end's own report 4705 bytes
    error_message_test.go:344: error message 144 bytes, the end's own report 4705 bytes
    error_message_test.go:344: error message 144 bytes, the end's own report 4715 bytes
    error_message_test.go:344: error message 144 bytes, the peer's report 8229 bytes
    error_message_test.go:344: error message 144 bytes, the peer's report 8245 bytes
    error_message_test.go:344: error message 144 bytes, the peer's report 8245 bytes
    error_message_test.go:344: error message 144 bytes, the peer's report 8229 bytes
    error_message_test.go:344: error message 144 bytes, the peer's report 8245 bytes
--- PASS: TestErrorMessageFromListener (0.38s)
    --- PASS: TestErrorMessageFromListener/request_not_JSON (0.13s)
    --- PASS: TestErrorMessageFromListener/request_of_another_version (0.01s)
    --- PASS: TestErrorMessageFromListener/request_of_an_unknown_mode (0.02s)
    --- PASS: TestErrorMessageFromListener/request_of_another_mode (0.01s)
    --- PASS: TestErrorMessageFromListener/response_not_JSON (0.02s)
    --- PASS: TestErrorMessageFromListener/response_of_another_version (0.01s)
    --- PASS: TestErrorMessageFromListener/response_without_the_report (0.02s)
    --- PASS: TestErrorMessageFromListener/report_that_is_not_a_report (0.02s)
    --- PASS: TestErrorMessageFromListener/report_relayed_from_another_session (0.03s)
    --- PASS: TestErrorMessageFromListener/report_with_a_broken_signature (0.02s)
    --- PASS: TestErrorMessageFromListener/warn_verdict (0.03s)
    --- PASS: TestErrorMessageFromListener/expired_evidence (0.03s)
    --- PASS: TestErrorMessageFromListener/TRAIN_measurement_mismatch (0.02s)
    error_message_test.go:365: error message 207 bytes, no report 0 bytes
    error_message_test.go:365: error message 206 bytes, no report 0 bytes
    error_message_test.go:365: error message 167 bytes, no report 0 bytes
    error_message_test.go:365: error message 166 bytes, no report 0 bytes
    error_message_test.go:365: error message 197 bytes, the end's own report 4705 bytes
    error_message_test.go:365: error message 197 bytes, the end's own report 4715 bytes
    error_message_test.go:365: error message 144 bytes, the end's own report 4705 bytes
    error_message_test.go:365: error message 144 bytes, the end's own report 4705 bytes
    error_message_test.go:365: error message 144 bytes, the peer's report 8229 bytes
    error_message_test.go:365: error message 144 bytes, the peer's report 8229 bytes
    error_message_test.go:365: error message 144 bytes, the peer's report 8245 bytes
    error_message_test.go:365: error message 144 bytes, the peer's report 8229 bytes
    error_message_test.go:365: error message 144 bytes, the peer's report 8245 bytes
--- PASS: TestErrorMessageFromDialer (4.21s)
    --- PASS: TestErrorMessageFromDialer/request_not_JSON (0.31s)
    --- PASS: TestErrorMessageFromDialer/request_of_another_version (0.32s)
    --- PASS: TestErrorMessageFromDialer/request_of_an_unknown_mode (0.32s)
    --- PASS: TestErrorMessageFromDialer/request_of_another_mode (0.33s)
    --- PASS: TestErrorMessageFromDialer/response_not_JSON (0.31s)
    --- PASS: TestErrorMessageFromDialer/response_of_another_version (0.32s)
    --- PASS: TestErrorMessageFromDialer/response_without_the_report (0.32s)
    --- PASS: TestErrorMessageFromDialer/report_that_is_not_a_report (0.32s)
    --- PASS: TestErrorMessageFromDialer/report_relayed_from_another_session (0.34s)
    --- PASS: TestErrorMessageFromDialer/report_with_a_broken_signature (0.33s)
    --- PASS: TestErrorMessageFromDialer/warn_verdict (0.32s)
    --- PASS: TestErrorMessageFromDialer/expired_evidence (0.33s)
    --- PASS: TestErrorMessageFromDialer/TRAIN_measurement_mismatch (0.33s)
--- PASS: TestErrorMessageReceived (0.36s)
    --- PASS: TestErrorMessageReceived/listener (0.03s)
    --- PASS: TestErrorMessageReceived/dialer (0.33s)
    error_message_test.go:441: response 267 bytes
    error_message_test.go:490: response 267 bytes
--- PASS: TestErrorMessageOwnAttesterDown (0.41s)
    --- PASS: TestErrorMessageOwnAttesterDown/listener,_hand-made_client (0.06s)
    --- PASS: TestErrorMessageOwnAttesterDown/dialer,_hand-made_server (0.34s)
    --- PASS: TestErrorMessageOwnAttesterDown/dialer,_real_listener (0.01s)
--- PASS: TestErrorMessageRelaysPeerText (0.67s)
    --- PASS: TestErrorMessageRelaysPeerText/error_in_the_response,_listener (0.02s)
    --- PASS: TestErrorMessageRelaysPeerText/error_in_the_response,_dialer (0.33s)
    --- PASS: TestErrorMessageRelaysPeerText/version_of_the_request,_listener (0.02s)
    --- PASS: TestErrorMessageRelaysPeerText/version_of_the_request,_dialer (0.31s)
--- PASS: TestCMCFindingN6ErrorBeforeRequest (2.03s)
    --- PASS: TestCMCFindingN6ErrorBeforeRequest/hand-made_server (0.02s)
    --- PASS: TestCMCFindingN6ErrorBeforeRequest/real_listener (2.02s)
--- PASS: TestCMCFindingN8DialerKeepsConnection (1.05s)
--- PASS: TestErrorMessageSilentCloses (2.07s)
    --- PASS: TestErrorMessageSilentCloses/handshake_timeout (1.01s)
    --- PASS: TestErrorMessageSilentCloses/validity_ended_before_Accept (1.06s)
PASS
ok  	github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls	11.220s
```

The whole package, run after it:

```text
ok  	github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls	81.436s
ok  	github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls/atlstest	0.071s
?   	github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls/internal/testhook	[no test files]
ok  	github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls/provision	0.110s
```

## Limits

- One workstation, loopback addresses, mock evidence (CMC's software driver), each zone's stand-in
  `cmcd` in the test process. The messages are CMC's own and do not depend on the network; their
  sizes grow with longer (IPv6) addresses, which the 512-byte bound allows for.
- Two cases of the list under "The verification result on the wire" (the binding export and the
  deadline reset failing after `success: true`) cannot be provoked without a seam and are not tested.
- The departures these tests pin are declared in [specification changes](../../specifications.md),
  pending confirmation. The Annex A row "Error Message" stays pending until then.
