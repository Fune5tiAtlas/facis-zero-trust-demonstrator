package atls_test

// Limitation N5 on the wire: when the peer's response carries an error, CMC v0.9.15 returns from
// the exchange without waiting for its own response to be sent (attestedtls attestation.go:188-190,
// the wait is at 196) and writes its handshake-complete message (attestation.go:240) while the
// goroutine of attestation.go:174-178 may still be writing the response. Each message is two writes,
// the length and the payload (backend.go:28-52), so the peer can receive the two messages in order,
// swapped, interleaved, or the response not at all when the end closes first. These tests drive that
// path with a peer that sends its response with an error at once, without reading first, as a CMC
// peer whose own attester fails does (attestation.go:159-178), and name the outcome of each run
// (grep RACE in the -v output). The order is not pinned: every outcome is accepted. What holds in
// every outcome is pinned: the real end refuses and keeps no channel; everything it sends after the
// peer's response is its own response and handshake-complete message, or one of them, each whole, and
// nothing else (so no answer to the application bytes); and it closes the connection within its bound.

import (
	"bytes"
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
// usually far larger, and CMC's own reader would allocate it (backend.go:66,73).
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
	outcome  string
	complete []byte // the real end's handshake-complete message, when it arrived whole
	stream   []byte // every byte the real end sent after the peer's response
	wire
}

// teeConn keeps every byte read through it.
type teeConn struct {
	net.Conn
	got []byte
}

func (c *teeConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.got = append(c.got, p[:n]...)
	return n, err
}

// accounted splits stream into the real end's two messages as CMC writes them: the response and the
// handshake-complete message, each a length write followed by a payload write (backend.go:34,43),
// the four writes in any order that keeps each length before its payload, or only one of the two
// messages, or none. The response is written by the goroutine (attestation.go:174-178), which the
// end's close can interrupt between its two writes: the response may then be its length alone (cut).
// It returns the two payloads (nil for a message absent or cut) and ok when the stream is exactly
// that, with no byte left over; the response must parse as a response and the handshake-complete
// message as one.
func accounted(stream []byte) (resp, complete []byte, respCut, ok bool) {
	orders := [][]string{
		{"RL", "RP", "CL", "CP"}, {"CL", "CP", "RL", "RP"}, {"RL", "CL", "RP", "CP"},
		{"RL", "CL", "CP", "RP"}, {"CL", "RL", "RP", "CP"}, {"CL", "RL", "CP", "RP"},
		{"RL", "RP"}, {"CL", "CP"}, {},
		{"RL", "CL", "CP"}, {"CL", "CP", "RL"}, {"RL"}, // the response cut after its length
	}
	for _, order := range orders {
		pos, lens, payload := 0, map[byte]int{}, map[byte][]byte{}
		fits := true
		for _, tok := range order {
			if tok[1] == 'L' {
				if pos+4 > len(stream) {
					fits = false
					break
				}
				lens[tok[0]] = int(binary.BigEndian.Uint32(stream[pos : pos+4]))
				pos += 4
				continue
			}
			n := lens[tok[0]]
			if n == 0 || pos+n > len(stream) {
				fits = false
				break
			}
			payload[tok[0]] = stream[pos : pos+n]
			pos += n
		}
		if !fits || pos != len(stream) {
			continue
		}
		if r, has := payload['R']; has && frameKind(r) != "response" {
			continue
		}
		if c, has := payload['C']; has && frameKind(c) != "complete" {
			continue
		}
		_, rl := lens['R']
		_, rp := payload['R']
		return payload['R'], payload['C'], rl && !rp, true
	}
	return nil, nil, false, false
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
	tc := &teeConn{Conn: c}
	var kinds []string
	bad := false
	f1, b1, err1 := rawFrame(tc, wireWait)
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
		f2, b2, err2 := rawFrame(tc, wireWait)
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
	r.after, r.closed = afterLast(tc, wireWait)
	if r.closed {
		r.closeIn = time.Since(last)
	}
	r.stream = tc.got
	return r
}

// checkRace pins what holds in every outcome: no channel, a typed refusal, the stream after the
// peer's response made of the real end's own messages and nothing else, the connection closed within
// the timeout; and the handshake-complete message, wherever it lies in the stream, states the failure
// with an error.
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
	resp, complete, cut, ok := accounted(r.stream)
	if !ok {
		t.Fatalf("the %d bytes after the peer's response are not the real end's response and handshake-complete message: %q", len(r.stream), r.stream)
	}
	if complete != nil {
		failureMessage(t, complete)
	}
	if r.complete != nil && !bytes.Equal(r.complete, complete) {
		t.Fatalf("the handshake-complete message read is not the one in the stream")
	}
	closedWithin(t, r.wire, raceTimeout+closeSlack)
	t.Logf("RACE %s | %s | refused %v | closed %v after the peer's last message | stream: response %s, complete %v", end, r.outcome, kindOf(err), r.closeIn.Round(100*time.Microsecond), presence(resp != nil, cut), complete != nil)
}

// presence names how the response is in the stream: whole, cut after its length, or absent.
func presence(whole, cut bool) string {
	switch {
	case whole:
		return "whole"
	case cut:
		return "cut"
	}
	return "absent"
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
// Every outcome named above is accepted and logged, so this is not a regression pin of the order;
// the invariant of checkRace is not negotiable.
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

// TestRaceStreamAccounting shows accounted is not vacuous: it takes each order of the four writes,
// and refuses application bytes after them, a message cut short and bytes that are not a message.
func TestRaceStreamAccounting(t *testing.T) {
	resp := []byte(`{"version":"1.2.0","report":"cmVwb3J0"}`)
	done := []byte(`{"version":"1.2.0","success":false,"error":"refused"}`)
	length := func(b []byte) []byte { return binary.BigEndian.AppendUint32(nil, uint32(len(b))) }
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	good := map[string][]byte{
		"in order":     cat(length(resp), resp, length(done), done),
		"swapped":      cat(length(done), done, length(resp), resp),
		"interleaved":  cat(length(resp), length(done), done, resp),
		"no response":  cat(length(done), done),
		"no complete":  cat(length(resp), resp),
		"nothing":      nil,
		"response cut": cat(length(done), done, length(resp)),
	}
	for name, s := range good {
		if _, _, _, ok := accounted(s); !ok {
			t.Errorf("%s: refused a stream of the real end's own messages", name)
		}
	}
	bad := map[string][]byte{
		"application bytes after": cat(length(resp), resp, length(done), done, appData),
		"a message cut short":     cat(length(resp), resp, length(done), done[:10]),
		"not a message":           cat(length(appData), appData),
		"complete cut short":      cat(length(resp), resp, length(done)),
	}
	for name, s := range bad {
		if _, _, _, ok := accounted(s); ok {
			t.Errorf("%s: accepted", name)
		}
	}
}
