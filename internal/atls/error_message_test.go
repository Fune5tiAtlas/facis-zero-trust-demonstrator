package atls_test

// ZT-33 on the wire: what each end of the attested channel tells its peer when the attestation
// exchange fails, whether the peer can read it, and whether anything follows it. The messages are
// CMC's own (attestedtls v0.9.15, attestation.go: aTlsHandshakeComplete); the wrapper only decides
// their content through the result callback. Each test drives a real end (the wrapper's Listener
// or Dial) against a hand-made peer that reads the raw frames.
//
// Existing tests that already assert part of an error case, and what the tests here add:
//
//   - TestMalformedRequestDoesNotAdvance (modes_test.go): the listener answers a request that is
//     not JSON, of another version, of an unknown mode or asking for no attestation with
//     success false and an error. Added here: the same requests against a real dialer, the raw
//     message checked as JSON with its version, the typed refusal, the nothing-follows read and
//     the size.
//   - TestMalformedResponseRejected (modes_test.go): the listener answers a response that is not
//     JSON, of another version, without the report or with one that is not a report with success
//     false and an error. Added here: the dialer side, the typed refusal, the nothing-follows read
//     and the size.
//   - TestRelayedReportRefused, TestReportWithInvalidSignatureRefused (behaviour_test.go): the
//     listener refuses those reports with its typed refusal and closes. Added here: the message
//     the peer receives, from both ends, with its size.
//   - TestListenerVerdictOnTheWire, TestDialerVerdictOnTheWire (verdict_test.go): success false
//     and an error for a warn verdict, expired evidence and a peer verifier's refusal. Added here:
//     the nothing-follows read and the size, for the same cases.
//   - TestOneSidedModeLimitations, "own attester down" (modes_test.go, N11): a listener in
//     ModeServer whose attester is down, against a real dialer and against a peer claiming
//     success. Added here: the dialer in ModeClient, its raw response, and a peer that refuses.
//   - TestAttesterUnavailable, TestNoResultBeforeFailure (behaviour_test.go): an end whose own
//     attester is down in mutual mode is refused at both ends. Added here: what goes on the wire
//     (N6, TestCMCFindingN6ErrorBeforeRequest).
//   - TestCMCFindingN1GoroutineLeakOnPeerError (libapi_test.go): a dialer fails on a response
//     carrying an error. Added here: that the text is repeated to the peer without a bound.
//   - TestPendingConnectionExpires, "channel lifetime ends first" (bounds_test.go): the refusal
//     when the lifetime ends before Accept. Added here: what the peer saw on the wire.
//   - classify_test.go, regression_test.go: the refusal's sentinel from CMC's text; no wire.

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/Fraunhofer-AISEC/cmc/attestedtls"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls/atlstest"
)

// errorMessageBound is the size limit of an error message where its handshake produced no
// attestation report to compare it with (ZT-33's size criterion). The longest such message of
// CMC v0.9.15 measured by these tests is the response of an end whose own attester is down, 267
// bytes with two IPv4 loopback addresses and the attester's; the bound leaves room for IPv6
// addresses in their place.
//
// Sizes measured on 2026-12-08 (go test -v), at both ends alike: a refusal of a request 166 to 207
// bytes, with no report; a refusal of a response 144 to 197 bytes, against the end's own report
// of about 4,700 bytes; a refusal of a report or of the verdict on it 144 bytes, against the peer's
// report of about 8,200 bytes; the response of an end whose own attester is down 267 bytes.
const errorMessageBound = 512

// wireWait bounds every read of a hand-made peer that expects a message or the end of the stream.
const wireWait = 10 * time.Second

// quietWait is how long a hand-made peer listens for anything after the last message, where the
// real end is not expected to close the connection (the dialer, N8).
const quietWait = 300 * time.Millisecond

// readFrame reads one attested-TLS frame with a deadline. It never touches a testing.T, so a
// hand-made server may call it from its own goroutine.
func readFrame(c net.Conn) ([]byte, error) {
	_ = c.SetReadDeadline(time.Now().Add(wireWait))
	return attestedtls.Read(c)
}

func writeMsg(c net.Conn, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return attestedtls.Write(data, c)
}

// afterLast reads whatever the real end sends after the hand-made peer's last message, for at
// most wait: the bytes read, and whether the stream ended (end of stream or reset, not a timeout).
func afterLast(c net.Conn, wait time.Duration) (data []byte, closed bool) {
	_ = c.SetReadDeadline(time.Now().Add(wait))
	buf := make([]byte, 4096)
	for {
		n, err := c.Read(buf)
		data = append(data, buf[:n]...)
		if err != nil {
			var ne net.Error
			return data, !errors.As(err, &ne) || !ne.Timeout()
		}
	}
}

// errorCase is one way the attestation exchange fails at the real end.
type errorCase struct {
	name string
	// request, when set, is what the hand-made peer sends instead of its request.
	request []byte
	// response, when set, builds what the hand-made peer sends instead of its honest response.
	response func(t *testing.T, c *tls.Conn, peer *atlstest.Zone) []byte
	// config adjusts the real end's configuration: the end's own refusals.
	config func(atls.Config) atls.Config
	// peerReport: the hand-made peer's response carries a report of the peer, the one the size
	// of the error message is compared with. Otherwise the real end's own report is, if it sent one.
	peerReport bool
	// want is the real end's refusal.
	want error
}

func mutualRequest() []byte {
	b, _ := json.Marshal(attestedtls.AtlsHandshakeRequest{Version: atlsVersion, Attest: attestedtls.Attest_Mutual})
	return b
}

func ownReport(t *testing.T, c *tls.Conn, peer *atlstest.Zone) []byte {
	return peer.Report(t, bindNonce(exporter(t, c), peer.Cert.Certificate[0]))
}

func responseWith(report []byte) []byte {
	b, _ := json.Marshal(attestedtls.AtlsHandshakeResponse{Version: atlsVersion, Report: report})
	return b
}

func fixedResponse(raw string) func(*testing.T, *tls.Conn, *atlstest.Zone) []byte {
	return func(*testing.T, *tls.Conn, *atlstest.Zone) []byte { return []byte(raw) }
}

// errorCases are the failures of the exchange that end with an error message from the real end.
// The verdict cases of verdict_test.go that refuse the peer are appended in init.
var errorCases = []errorCase{
	{name: "request not JSON", request: []byte("GET / HTTP/1.1\r\nHost: zone-b\r\n\r\n"), want: atls.ErrPlainTLS},
	{name: "request of another version", request: []byte(`{"version":"0.0.1","attest":0}`), want: atls.ErrPlainTLS},
	{name: "request of an unknown mode", request: []byte(`{"version":"` + atlsVersion + `","attest":7}`), want: atls.ErrAttestModeMismatch},
	{name: "request of another mode", request: []byte(`{"version":"` + atlsVersion + `","attest":2}`), want: atls.ErrAttestModeMismatch},
	{name: "response not JSON", response: fixedResponse("not an attestation response"), want: atls.ErrNotAttested},
	{name: "response of another version", response: fixedResponse(`{"version":"0.0.1","report":"` + base64.StdEncoding.EncodeToString([]byte("{}")) + `"}`), want: atls.ErrPlainTLS},
	{name: "response without the report", response: fixedResponse(`{"version":"` + atlsVersion + `"}`), want: atls.ErrNotAttested},
	{name: "report that is not a report", response: fixedResponse(`{"version":"` + atlsVersion + `","report":"` + base64.StdEncoding.EncodeToString([]byte("garbage")) + `"}`), want: atls.ErrNotAttested},
	{name: "report relayed from another session", peerReport: true, want: atls.ErrBindingMismatch,
		response: func(t *testing.T, _ *tls.Conn, peer *atlstest.Zone) []byte {
			other := make([]byte, 32)
			_, _ = rand.Read(other)
			return responseWith(peer.Report(t, bindNonce(other, peer.Cert.Certificate[0])))
		}},
	{name: "report with a broken signature", peerReport: true, want: atls.ErrNotAttested,
		response: func(t *testing.T, c *tls.Conn, peer *atlstest.Zone) []byte {
			return responseWith(withBrokenSignature(t, ownReport(t, c, peer)))
		}},
}

func init() {
	for _, v := range verdictCases {
		if v.want != nil {
			errorCases = append(errorCases, errorCase{name: v.name, config: v.config, peerReport: true, want: v.want})
		}
	}
}

// wire is what a hand-made peer saw of one handshake with a real end.
type wire struct {
	response []byte // the real end's response, nil when it sent none
	complete []byte // the real end's handshake-complete message
	peerResp []byte // the response the hand-made peer sent
	after    []byte // bytes the real end sent after the hand-made peer's last message
	closed   bool   // the real end's side of the stream ended within the wait
	err      error  // the exchange broke off
}

// handMadePeer runs one attestation exchange in mutual mode against a real end on c, with the
// fault of tc, and answers the real end's handshake-complete message with complete. Both ends of
// the protocol send their request first, so the order is the same against a listener and a
// dialer. The real end's response is read before the hand-made one is sent: on the paths where
// CMC returns early it writes its response and its handshake-complete message concurrently, and
// the frames could interleave (N5).
func handMadePeer(t *testing.T, c *tls.Conn, peer *atlstest.Zone, tc errorCase, complete attestedtls.AtlsHandshakeComplete, wait time.Duration) (w wire) {
	if _, w.err = readFrame(c); w.err != nil { // the real end's request
		return w
	}
	req := tc.request
	if req == nil {
		req = mutualRequest()
	}
	if w.err = attestedtls.Write(req, c); w.err != nil {
		return w
	}
	if tc.request == nil {
		if w.response, w.err = readFrame(c); w.err != nil {
			return w
		}
		if tc.response != nil {
			w.peerResp = tc.response(t, c, peer)
		} else {
			w.peerResp = responseWith(ownReport(t, c, peer))
		}
		if w.err = attestedtls.Write(w.peerResp, c); w.err != nil {
			return w
		}
	}
	if w.complete, w.err = readFrame(c); w.err != nil {
		return w
	}
	if w.err = writeMsg(c, complete); w.err != nil {
		return w
	}
	w.after, w.closed = afterLast(c, wait)
	return w
}

// peerAccepts is the hand-made peer's handshake-complete message: it has nothing against the
// real end, so any failure the real end reports is its own.
var peerAccepts = attestedtls.AtlsHandshakeComplete{Version: atlsVersion, Success: true}

// refusingListener runs tc against a real listener with a hand-made client and returns what the
// client saw and what Accept returned.
func refusingListener(t *testing.T, tc errorCase, complete attestedtls.AtlsHandshakeComplete) (wire, accepted) {
	t.Helper()
	f := newFixture(t)
	cfg := f.b.Config(t, f.a)
	if tc.config != nil {
		cfg = tc.config(cfg)
	}
	ln := listen(t, cfg)
	acc := acceptOne(ln, 20*time.Second)
	c := fakeTLSClient(t, ln.Addr().String(), f.a)
	w := handMadePeer(t, c, f.a, tc, complete, wireWait)
	return w, <-acc
}

// refusingDialer runs tc against a real dialer with a hand-made server and returns what the
// server saw and what Dial returned.
func refusingDialer(t *testing.T, tc errorCase, complete attestedtls.AtlsHandshakeComplete) (wire, *atls.Conn, error) {
	t.Helper()
	f := newFixture(t)
	cfg := f.a.Config(t, f.b)
	if tc.config != nil {
		cfg = tc.config(cfg)
	}
	got := make(chan wire, 1)
	addr := fakeTLSServer(t, f.b, func(c *tls.Conn) {
		defer func() { _ = c.Close() }()
		got <- handMadePeer(t, c, f.b, tc, complete, quietWait)
	})
	conn, err := dial(t, addr, cfg)
	select {
	case w := <-got:
		return w, conn, err
	case <-time.After(2 * wireWait):
		t.Fatal("the hand-made server did not finish")
		return wire{}, conn, err
	}
}

// failureMessage checks raw is a machine-readable handshake-complete message stating failure
// with a human-readable error, and returns it.
func failureMessage(t *testing.T, raw []byte) attestedtls.AtlsHandshakeComplete {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("the error message is not JSON: %q", raw)
	}
	for _, k := range []string{"attest", "report"} {
		if _, ok := m[k]; ok {
			t.Fatalf("the error message carries %q, it is not a handshake-complete message: %s", k, raw)
		}
	}
	var done attestedtls.AtlsHandshakeComplete
	if err := json.Unmarshal(raw, &done); err != nil {
		t.Fatal(err)
	}
	if _, ok := m["success"]; !ok || done.Success || done.Version != atlsVersion || strings.TrimSpace(done.Error) == "" {
		t.Fatalf("not a failure with a human-readable error: %s", raw)
	}
	return done
}

// nothingFollows checks that the real end sent nothing after its error message and, where it
// must close (closes), that the stream ended.
func nothingFollows(t *testing.T, w wire, closes bool) {
	t.Helper()
	if len(w.after) > 0 {
		t.Fatalf("%d bytes followed the error message: %q", len(w.after), w.after)
	}
	if closes && !w.closed {
		t.Fatal("the connection was not closed after the error message")
	}
}

// sizeWithin applies ZT-33's size criterion: the error message is shorter than the report
// exchanged in the same handshake (the peer's that was refused, else the end's own), or within
// errorMessageBound where the handshake produced none.
func sizeWithin(t *testing.T, tc errorCase, w wire, msg []byte) {
	t.Helper()
	var report []byte
	whose := "no report"
	if tc.peerReport {
		var r attestedtls.AtlsHandshakeResponse
		_ = json.Unmarshal(w.peerResp, &r)
		report, whose = r.Report, "the peer's report"
	} else if len(w.response) > 0 {
		var r attestedtls.AtlsHandshakeResponse
		if err := json.Unmarshal(w.response, &r); err != nil {
			t.Fatalf("the real end's response is not JSON: %q", w.response)
		}
		report, whose = r.Report, "the end's own report"
	}
	t.Logf("error message %d bytes, %s %d bytes", len(msg), whose, len(report))
	switch {
	case len(report) > 0 && len(msg) >= len(report):
		t.Errorf("error message %d bytes, %s %d bytes", len(msg), whose, len(report))
	case len(report) == 0 && len(msg) > errorMessageBound:
		t.Errorf("error message %d bytes with no report in the handshake, bound %d", len(msg), errorMessageBound)
	}
}

// ZT-33: a real listener that fails the exchange tells the hand-made client in a JSON
// handshake-complete message with success false and an error, refuses with a typed refusal,
// returns no channel, sends nothing more and closes the connection.
func TestErrorMessageFromListener(t *testing.T) {
	for _, tc := range errorCases {
		t.Run(tc.name, func(t *testing.T) {
			w, a := refusingListener(t, tc, peerAccepts)
			if w.err != nil {
				t.Fatalf("the exchange broke off: %v", w.err)
			}
			failureMessage(t, w.complete)
			if a.conn != nil {
				t.Fatal("a channel was returned")
			}
			assertRefusal(t, a.err, tc.want)
			nothingFollows(t, w, true)
			sizeWithin(t, tc, w, w.complete)
		})
	}
}

// ZT-33: the same for a real dialer against a hand-made server. The dialer does not close its
// connection (N8, TestCMCFindingN8DialerKeepsConnection), so the server only checks that nothing
// follows the message.
func TestErrorMessageFromDialer(t *testing.T) {
	for _, tc := range errorCases {
		t.Run(tc.name, func(t *testing.T) {
			w, conn, err := refusingDialer(t, tc, peerAccepts)
			if w.err != nil {
				t.Fatalf("the exchange broke off: %v", w.err)
			}
			failureMessage(t, w.complete)
			if conn != nil {
				t.Fatal("a channel was returned")
			}
			assertRefusal(t, err, tc.want)
			nothingFollows(t, w, false)
			sizeWithin(t, tc, w, w.complete)
		})
	}
}

// peerRefuses is a hand-made peer's handshake-complete message stating failure.
var peerRefuses = attestedtls.AtlsHandshakeComplete{Version: atlsVersion, Success: false, Error: "hand-made peer: attestation of the real end failed"}

// successMessage checks raw is a handshake-complete message stating success.
func successMessage(t *testing.T, raw []byte) {
	t.Helper()
	var done attestedtls.AtlsHandshakeComplete
	if err := json.Unmarshal(raw, &done); err != nil || !done.Success || done.Error != "" {
		t.Fatalf("the real end did not report success: %q", raw)
	}
}

// ZT-33: an end that is told success false after an exchange it accepted refuses the channel as
// not attested. The listener closes the connection; nothing follows at either end.
func TestErrorMessageReceived(t *testing.T) {
	honest := errorCase{name: "honest exchange"}
	t.Run("listener", func(t *testing.T) {
		w, a := refusingListener(t, honest, peerRefuses)
		if w.err != nil {
			t.Fatalf("the exchange broke off: %v", w.err)
		}
		successMessage(t, w.complete)
		if a.conn != nil {
			t.Fatal("a channel was returned")
		}
		assertRefusal(t, a.err, atls.ErrNotAttested)
		nothingFollows(t, w, true)
	})
	t.Run("dialer", func(t *testing.T) {
		w, conn, err := refusingDialer(t, honest, peerRefuses)
		if w.err != nil {
			t.Fatalf("the exchange broke off: %v", w.err)
		}
		successMessage(t, w.complete)
		if conn != nil {
			t.Fatal("a channel was returned")
		}
		assertRefusal(t, err, atls.ErrNotAttested)
		nothingFollows(t, w, false)
	})
}

// attesterDownResponse checks raw is a response with a human-readable error and no report, and
// within errorMessageBound: no report exists in a handshake whose only prover failed.
func attesterDownResponse(t *testing.T, raw []byte) {
	t.Helper()
	var r attestedtls.AtlsHandshakeResponse
	if err := json.Unmarshal(raw, &r); err != nil || r.Version != atlsVersion || strings.TrimSpace(r.Error) == "" || len(r.Report) != 0 {
		t.Fatalf("not a response stating the failure without a report: %q", raw)
	}
	t.Logf("response %d bytes", len(raw))
	if len(raw) > errorMessageBound {
		t.Errorf("response %d bytes, bound %d", len(raw), errorMessageBound)
	}
}

// ZT-33 when an end's own attester is down while it must present a report: CMC states the failure
// in the response, not in the handshake-complete message (N11), and a peer that refuses on it
// leaves no channel at either end. Mutual mode fails earlier, before the request (N6); the
// one-sided mode in which the failing end is the only prover reaches the response. The listener
// in ModeServer against a real dialer is TestOneSidedModeLimitations.
func TestErrorMessageOwnAttesterDown(t *testing.T) {
	t.Run("listener, hand-made client", func(t *testing.T) {
		f := newFixture(t)
		sc := withMode(f.b.Config(t, f.a), atls.ModeServer)
		sc.CmcdAddr = atlstest.UnreachableCmcd(t)
		ln := listen(t, sc)
		acc := acceptOne(ln, 20*time.Second)
		c := fakeTLSClient(t, ln.Addr().String(), f.a)
		recvMsg(t, c)
		sendMsg(t, c, attestedtls.AtlsHandshakeRequest{Version: atlsVersion, Attest: attestedtls.Attest_Server})
		attesterDownResponse(t, recvMsg(t, c))
		sendMsg(t, c, attestedtls.AtlsHandshakeResponse{Version: atlsVersion})
		successMessage(t, recvMsg(t, c)) // N11: the failing end reports no failure of its own
		sendMsg(t, c, peerRefuses)
		a := <-acc
		if a.conn != nil {
			t.Fatal("a channel was returned")
		}
		assertRefusal(t, a.err, atls.ErrNotAttested)
		after, closed := afterLast(c, wireWait)
		nothingFollows(t, wire{after: after, closed: closed}, true)
	})
	t.Run("dialer, hand-made server", func(t *testing.T) {
		f := newFixture(t)
		cc := withMode(f.a.Config(t, f.b), atls.ModeClient)
		cc.CmcdAddr = atlstest.UnreachableCmcd(t)
		got := make(chan [3][]byte, 1)
		addr := fakeTLSServer(t, f.b, func(c *tls.Conn) {
			defer func() { _ = c.Close() }()
			var msgs [3][]byte
			defer func() { got <- msgs }()
			if _, err := readFrame(c); err != nil {
				return
			}
			if writeMsg(c, attestedtls.AtlsHandshakeRequest{Version: atlsVersion, Attest: attestedtls.Attest_Client}) != nil {
				return
			}
			var err error
			if msgs[0], err = readFrame(c); err != nil {
				return
			}
			if writeMsg(c, attestedtls.AtlsHandshakeResponse{Version: atlsVersion}) != nil {
				return
			}
			if msgs[1], err = readFrame(c); err != nil {
				return
			}
			if writeMsg(c, peerRefuses) != nil {
				return
			}
			msgs[2], _ = afterLast(c, quietWait)
		})
		conn, err := dial(t, addr, cc)
		var msgs [3][]byte
		select {
		case msgs = <-got:
		case <-time.After(2 * wireWait):
			t.Fatal("the hand-made server did not finish")
		}
		attesterDownResponse(t, msgs[0])
		successMessage(t, msgs[1])
		if conn != nil {
			t.Fatal("a channel was returned")
		}
		assertRefusal(t, err, atls.ErrNotAttested)
		nothingFollows(t, wire{after: msgs[2]}, false)
	})
	t.Run("dialer, real listener", func(t *testing.T) {
		f := newFixture(t)
		ln := listen(t, withMode(f.b.Config(t, f.a), atls.ModeClient))
		acc := acceptOne(ln, 20*time.Second)
		cc := withMode(f.a.Config(t, f.b), atls.ModeClient)
		cc.CmcdAddr = atlstest.UnreachableCmcd(t)
		conn, err := dial(t, ln.Addr().String(), cc)
		if conn != nil {
			t.Fatal("the dialer kept a channel")
		}
		assertRefusal(t, err, atls.ErrNotAttested)
		a := <-acc
		if a.conn != nil {
			t.Fatal("the listener kept a channel")
		}
		assertRefusal(t, a.err, atls.ErrNotAttested)
	})
}

// ZT-33's size criterion does not hold for text CMC relays from the peer: an error in the peer's
// response, and the version string of the peer's request, are repeated in the real end's
// handshake-complete message whatever their length. Pinned so that a CMC change is noticed.
func TestErrorMessageRelaysPeerText(t *testing.T) {
	long := strings.Repeat("x", 4*errorMessageBound)
	cases := []errorCase{
		{name: "error in the response", want: atls.ErrNotAttested, response: func(*testing.T, *tls.Conn, *atlstest.Zone) []byte {
			b, _ := json.Marshal(attestedtls.AtlsHandshakeResponse{Version: atlsVersion, Error: long})
			return b
		}},
		{name: "version of the request", want: atls.ErrPlainTLS, request: []byte(`{"version":"` + long + `","attest":0}`)},
	}
	check := func(t *testing.T, w wire) {
		t.Helper()
		if w.err != nil {
			t.Fatalf("the exchange broke off: %v", w.err)
		}
		done := failureMessage(t, w.complete)
		if !strings.Contains(done.Error, long) || len(w.complete) <= errorMessageBound {
			t.Fatalf("CMC no longer relays the peer's text without a bound: %d bytes, %.200s", len(w.complete), w.complete)
		}
	}
	for _, tc := range cases {
		t.Run(tc.name+", listener", func(t *testing.T) {
			w, a := refusingListener(t, tc, peerAccepts)
			check(t, w)
			assertRefusal(t, a.err, tc.want)
		})
		t.Run(tc.name+", dialer", func(t *testing.T) {
			w, _, err := refusingDialer(t, tc, peerAccepts)
			check(t, w)
			assertRefusal(t, err, tc.want)
		})
	}
}

// Finding N6: attestation messages carry no type. A dialer whose own attester is unreachable fails
// before it sends its request, and the first message its peer receives is its handshake-complete
// message. A real listener reads it as a request of mutual mode and carries on: it is not received
// as the error it is.
func TestCMCFindingN6ErrorBeforeRequest(t *testing.T) {
	t.Run("hand-made server", func(t *testing.T) {
		f := newFixture(t)
		cc := f.a.Config(t, f.b)
		cc.CmcdAddr = atlstest.UnreachableCmcd(t)
		first := make(chan []byte, 1)
		addr := fakeTLSServer(t, f.b, func(c *tls.Conn) {
			defer func() { _ = c.Close() }()
			raw, _ := readFrame(c)
			_ = writeMsg(c, peerAccepts)
			first <- raw
		})
		_, err := dial(t, addr, cc)
		assertRefusal(t, err, atls.ErrAttesterUnavailable)
		var raw []byte
		select {
		case raw = <-first:
		case <-time.After(2 * wireWait):
			t.Fatal("the hand-made server did not finish")
		}
		done := failureMessage(t, raw)
		if !strings.Contains(done.Error, "failed to fetch peer cache") {
			t.Fatalf("finding N6 no longer holds: first message %s", raw)
		}
	})
	t.Run("real listener", func(t *testing.T) {
		f := newFixture(t)
		sc := f.b.Config(t, f.a)
		// The listener waits for a response the failed dialer never sends; keep it short.
		sc.HandshakeTimeout = 2 * time.Second
		ln := listen(t, sc)
		acc := acceptOne(ln, 20*time.Second)
		cc := f.a.Config(t, f.b)
		cc.CmcdAddr = atlstest.UnreachableCmcd(t)
		_, err := dial(t, ln.Addr().String(), cc)
		assertRefusal(t, err, atls.ErrAttesterUnavailable)
		a := <-acc
		if a.conn != nil {
			t.Fatal("a channel was returned")
		}
		assertAnyRefusal(t, a.err)
		ae := refusalError(t, a.err)
		if ae.Reason == "the peer reported a failed attestation" || strings.Contains(a.err.Error(), "reports failed attestation") {
			t.Fatalf("finding N6 no longer holds: the listener received the dialer's error as an error: %v", a.err)
		}
		// The listener took the dialer's handshake-complete message for a request of mutual mode
		// and produced its own report for it.
		if attest, verify := f.b.CmcdCalls(); attest != 1 || verify != 0 {
			t.Fatalf("finding N6 no longer holds: the listener's cmcd made %d reports and %d verifications", attest, verify)
		}
	})
}

// Finding N8: CMC's dialer does not close the connection of a failed attestation; the socket is
// closed when the garbage collector finalises it. With collection off, the hand-made server's end
// stays open after Dial returned its refusal; a forced collection closes it. The dialer refuses
// here on its own verdict (warn), a path on which no CMC goroutine keeps the connection reachable:
// on the paths that leak one (N1) the connection stays open until the process ends.
func TestCMCFindingN8DialerKeepsConnection(t *testing.T) {
	f := newFixture(t)
	cc := atlstest.ForceVerdict(f.a.Config(t, f.b), "warn")
	conns := make(chan *tls.Conn, 1)
	addr := fakeTLSServer(t, f.b, func(c *tls.Conn) {
		w := handMadePeer(t, c, f.b, errorCase{}, peerAccepts, 0)
		if w.err != nil {
			_ = c.Close()
			c = nil
		}
		conns <- c
	})

	gc := debug.SetGCPercent(-1)
	t.Cleanup(func() { debug.SetGCPercent(gc) })
	runtime.GC() // start from a clean heap; nothing is collected from here on

	conn, err := dial(t, addr, cc)
	if conn != nil {
		t.Fatal("a channel was returned")
	}
	assertRefusal(t, err, atls.ErrNotAttested)
	var c *tls.Conn
	select {
	case c = <-conns:
	case <-time.After(2 * wireWait):
		t.Fatal("the hand-made server did not finish")
	}
	if c == nil {
		t.Fatal("the exchange broke off")
	}
	t.Cleanup(func() { _ = c.Close() })

	if after, closed := afterLast(c, time.Second); len(after) > 0 || closed {
		t.Fatalf("finding N8 no longer holds: after Dial returned, the server read %q, closed %v", after, closed)
	}

	deadline := time.Now().Add(10 * time.Second)
	for {
		runtime.GC()
		after, closed := afterLast(c, 100*time.Millisecond)
		if len(after) > 0 {
			t.Fatalf("the dialer sent %q after its refusal", after)
		}
		if closed {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the dialer's connection was not closed after forced garbage collections")
		}
	}
}

// ZT-33's residual: two refusals close the connection without an error message. A hand-made client
// that stays silent after TLS sees only the listener's request, then the end of the stream. A
// client told success true whose connection's validity ends before Accept takes it sees the end of
// the stream and nothing else.
func TestErrorMessageSilentCloses(t *testing.T) {
	t.Run("handshake timeout", func(t *testing.T) {
		f := newFixture(t)
		sc := f.b.Config(t, f.a)
		sc.HandshakeTimeout = time.Second
		ln := listen(t, sc)
		acc := acceptOne(ln, 20*time.Second)
		c := fakeTLSClient(t, ln.Addr().String(), f.a)
		var frames [][]byte
		for {
			raw, err := readFrame(c)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					t.Fatal("the listener did not close the connection")
				}
				break
			}
			frames = append(frames, raw)
		}
		if len(frames) != 1 || !bytes.Contains(frames[0], []byte(`"attest"`)) {
			t.Fatalf("the silent client received %q, want the listener's request only", frames)
		}
		a := <-acc
		if a.conn != nil {
			t.Fatal("a channel was returned")
		}
		assertRefusal(t, a.err, atls.ErrHandshakeTimeout)
	})
	t.Run("validity ended before Accept", func(t *testing.T) {
		f := newFixture(t)
		sc := f.b.Config(t, f.a)
		sc.ChannelLifetime = time.Second
		ln := listen(t, sc)
		c, done := honestClient(t, ln.Addr().String(), f.a)
		if !done.Success {
			t.Fatalf("the listener refused the honest client: %+v", done)
		}
		after, closed := afterLast(c, wireWait)
		nothingFollows(t, wire{after: after, closed: closed}, true)
		a := <-acceptOne(ln, 5*time.Second)
		if a.conn != nil {
			t.Fatal("a channel was returned")
		}
		assertRefusal(t, a.err, atls.ErrHandshakeTimeout)
	})
}
