package atls_test

// Limitation N5 on the wire: when the peer's response carries an error, CMC v0.9.15 returns from
// the exchange without waiting for its own response to be sent (attestedtls attestation.go:186-188,
// the wait is at 192) and writes its handshake-complete message (attestation.go:240) while the
// goroutine of attestation.go:173-177 may still be writing the response. Each message is two writes,
// the length and the payload (backend.go:28-52), so the peer can receive the two messages in order,
// swapped, interleaved, or the response not at all when the end closes first. These tests drive that
// path with a peer that sends its response with an error at once, without reading first, as a CMC
// peer whose own attester fails does (attestation.go:159-178), and name the outcome of each run
// (grep RACE in the -v output). What holds in every outcome is pinned: the real end refuses, keeps no
// channel, answers nothing after the error and closes the connection within its bound.

import (
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/Fraunhofer-AISEC/cmc/attestedtls"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls"
)

// raceTimeout is the real end's HandshakeTimeout in these tests: the bound on its close when the
// peer cannot answer.
const raceTimeout = 3 * time.Second

// maxFrame caps a frame the racing peer accepts: a length read from the middle of a message body is
// usually far larger, and CMC's own reader would allocate it (backend.go:66-74).
const maxFrame = 1 << 20

// The outcomes of one run, as the racing peer receives the real end's two messages.
const (
	raceInOrder     = "in order"    // the response, then the handshake-complete message
	raceSwapped     = "swapped"     // the handshake-complete message, then the response
	raceInterleaved = "interleaved" // a frame that is neither message, or a length taken from a body
	raceNoResponse  = "no response" // the handshake-complete message only, then the end of the stream
	raceNoComplete  = "no complete" // the response only, then the end of the stream
	raceNothing     = "nothing"     // the end of the stream before either message
)

// rawFrame reads one length-prefixed frame. bad reports bytes that cannot be a frame: a zero
// length, one above maxFrame, or the stream ending inside the frame.
func rawFrame(c net.Conn, wait time.Duration) (msg []byte, bad bool, err error) {
	_ = c.SetReadDeadline(time.Now().Add(wait))
	var l [4]byte
	if n, err := io.ReadFull(c, l[:]); err != nil {
		return nil, n > 0, err
	}
	size := binary.BigEndian.Uint32(l[:])
	if size == 0 || size > maxFrame {
		return nil, true, nil
	}
	msg = make([]byte, size)
	if _, err := io.ReadFull(c, msg); err != nil {
		return nil, true, err
	}
	return msg, false, nil
}

// frameKind names a frame: a handshake-complete message carries "success", a response does not.
func frameKind(msg []byte) string {
	var m map[string]json.RawMessage
	if json.Unmarshal(msg, &m) != nil {
		return ""
	}
	if _, ok := m["version"]; !ok {
		return ""
	}
	if _, ok := m["success"]; ok {
		return "complete"
	}
	return "response"
}

// raceRun is what the racing peer saw of one handshake.
type raceRun struct {
	outcome   string
	complete  []byte // the real end's handshake-complete message, when it arrived whole
	fragments int    // interleaved: bytes of the two messages left after the frames read
	wire
}

// racingPeer reads the real end's request, sends its request and at once a response with an error,
// then reads the first frame as CMC reads the response, answers with a handshake-complete message
// stating its failure (as CMC does after a response it cannot use), reads the second frame and
// writes application bytes. mode is the attestation mode of its request.
func racingPeer(c *tls.Conn, mode attestedtls.AttestSelect) (r raceRun) {
	if _, r.err = readFrame(c); r.err != nil { // the real end's request
		return r
	}
	req, _ := json.Marshal(attestedtls.AtlsHandshakeRequest{Version: atlsVersion, Attest: mode})
	if r.err = attestedtls.Write(req, c); r.err != nil {
		return r
	}
	resp, _ := json.Marshal(attestedtls.AtlsHandshakeResponse{Version: atlsVersion, Error: "internal error: prover: could not obtain own AR"})
	if r.err = attestedtls.Write(resp, c); r.err != nil {
		return r
	}
	var kinds []string
	bad := false
	f1, b1, err1 := rawFrame(c, wireWait)
	switch {
	case b1:
		bad = true
	case err1 == nil:
		kinds = append(kinds, frameKind(f1))
		if frameKind(f1) == "complete" {
			r.complete = f1
		}
	}
	mine := attestedtls.AtlsHandshakeComplete{Version: atlsVersion, Error: "atls response returned error"}
	_ = writeMsg(c, mine)
	last := time.Now()
	_, _ = c.Write(appData)
	if err1 == nil && !b1 {
		f2, b2, err2 := rawFrame(c, wireWait)
		switch {
		case b2:
			bad = true
		case err2 == nil:
			kinds = append(kinds, frameKind(f2))
			if frameKind(f2) == "complete" {
				r.complete = f2
			}
		}
	}
	for _, k := range kinds {
		if k == "" {
			bad = true
		}
	}
	switch {
	case bad:
		r.outcome = raceInterleaved
	case len(kinds) == 2 && kinds[0] == "response" && kinds[1] == "complete":
		r.outcome = raceInOrder
	case len(kinds) == 2 && kinds[0] == "complete" && kinds[1] == "response":
		r.outcome = raceSwapped
	case len(kinds) == 1 && kinds[0] == "complete":
		r.outcome = raceNoResponse
	case len(kinds) == 1 && kinds[0] == "response":
		r.outcome = raceNoComplete
	case len(kinds) == 0:
		r.outcome = raceNothing
	default:
		r.outcome = raceInterleaved // two of the same kind
	}
	r.after, r.closed = afterLast(c, wireWait)
	if r.closed {
		r.closeIn = time.Since(last)
	}
	if r.outcome == raceInterleaved {
		// What is left of the stream is the rest of the real end's two messages, cut where a length
		// was read from a body; it is not an answer to the application bytes.
		r.fragments, r.after = len(r.after), nil
	}
	return r
}

// checkRace pins what holds in every outcome: no channel, a typed refusal, nothing after the
// error, the connection closed within the timeout; and, where the handshake-complete message
// arrived whole, that it states the failure with an error.
func checkRace(t *testing.T, end string, r raceRun, conn net.Conn, err error) {
	t.Helper()
	if r.err != nil {
		t.Fatalf("the exchange broke off before the race: %v", r.err)
	}
	if conn != nil {
		t.Fatal("a channel was returned")
	}
	if !errors.Is(err, atls.ErrNotAttested) && !errors.Is(err, atls.ErrHandshakeTimeout) {
		t.Fatalf("got %v, want a refusal as not attested or a handshake timeout", err)
	}
	if r.complete != nil {
		failureMessage(t, r.complete)
	}
	nothingFollows(t, r.wire, true)
	closedWithin(t, r.wire, raceTimeout+closeSlack)
	t.Logf("RACE %s | %s | refused %v | closed %v after the peer's last message | %d fragment bytes", end, r.outcome, kindOf(err), r.closeIn.Round(100*time.Microsecond), r.fragments)
}

func kindOf(err error) string {
	switch {
	case errors.Is(err, atls.ErrHandshakeTimeout):
		return "ErrHandshakeTimeout"
	case errors.Is(err, atls.ErrNotAttested):
		return "ErrNotAttested"
	}
	return "other"
}

// TestErrorMessageResponseRace runs the peer-error path of N5 against a real listener and a real
// dialer in the mutual mode, and against a real listener in ModeClient (whose response is empty).
// Every outcome named above is accepted; the invariant of checkRace is not negotiable.
func TestErrorMessageResponseRace(t *testing.T) {
	t.Run("listener, mutual", func(t *testing.T) {
		f := newFixture(t)
		cfg := f.b.Config(t, f.a)
		cfg.HandshakeTimeout = raceTimeout
		ln := listen(t, cfg)
		acc := acceptOne(ln, 20*time.Second)
		c := fakeTLSClient(t, ln.Addr().String(), f.a)
		r := racingPeer(c, attestedtls.Attest_Mutual)
		a := <-acc
		var conn net.Conn
		if a.conn != nil {
			conn = a.conn
		}
		checkRace(t, "listener, mutual", r, conn, a.err)
	})
	t.Run("dialer, mutual", func(t *testing.T) {
		f := newFixture(t)
		cfg := f.a.Config(t, f.b)
		cfg.HandshakeTimeout = raceTimeout
		got := make(chan raceRun, 1)
		conns := make(chan *tls.Conn, 1)
		addr := fakeTLSServer(t, f.b, func(c *tls.Conn) {
			conns <- c
			got <- racingPeer(c, attestedtls.Attest_Mutual)
		})
		dc, err := dial(t, addr, cfg)
		var r raceRun
		select {
		case r = <-got:
		case <-time.After(3 * wireWait):
			t.Fatal("the hand-made server did not finish")
		}
		c := <-conns
		t.Cleanup(func() { _ = c.Close() })
		var conn net.Conn
		if dc != nil {
			conn = dc
		}
		checkRace(t, "dialer, mutual", r, conn, err)
	})
	t.Run("listener, ModeClient", func(t *testing.T) {
		f := newFixture(t)
		cfg := withMode(f.b.Config(t, f.a), atls.ModeClient)
		cfg.HandshakeTimeout = raceTimeout
		ln := listen(t, cfg)
		acc := acceptOne(ln, 20*time.Second)
		c := fakeTLSClient(t, ln.Addr().String(), f.a)
		r := racingPeer(c, attestedtls.Attest_Client)
		a := <-acc
		var conn net.Conn
		if a.conn != nil {
			conn = a.conn
		}
		checkRace(t, "listener, ModeClient", r, conn, a.err)
	})
}
