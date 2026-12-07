package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/connectorclient"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/if03"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/if03/if03fixture"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/statuslist"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/statuslist/statuslistfixture"
)

const (
	testIssuer   = "https://issuer.zone-a.test"
	testKid      = "demonstrator-issuer-v1"
	testRoute    = "participant-reader"
	outcomeIss   = "https://verification.zone-a.test"
	outcomeKid   = "verification-service-outcome-v1"
	testAudience = "https://hooks.zone-a.test/probe"
)

// zone stands in for the status-list service and the token store.
type zone struct {
	mu        sync.Mutex
	bit       int
	key       *ecdsa.PrivateKey
	base      string
	retired   []string // actor/scenario/request of the retirements received
	acquire   int      // status the acquisition answers: 200 activated or 409 refused
	signWrong bool     // sign the list with another key
}

func (z *zone) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /lists/participant.jwt", func(w http.ResponseWriter, r *http.Request) {
		z.mu.Lock()
		bit, key := z.bit, z.key
		if z.signWrong {
			key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		}
		z.mu.Unlock()
		set := map[int]statuslist.Status{}
		if bit == 1 {
			set[0] = statuslist.Status(1)
		}
		tok, err := statuslistfixture.Sign(r.Context(), statuslistfixture.Options{Key: key, Kid: testKid, Issuer: testIssuer,
			Subject: z.base + "/lists/participant.jwt", Bits: 1, Size: 16, Set: set, IssuedAt: time.Now(),
			ExpiresAt: time.Now().Add(5 * time.Minute), TTL: 30 * time.Second})
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Header().Set("Content-Type", "application/statuslist+jwt")
		_, _ = io.WriteString(w, tok)
	})
	mux.HandleFunc("PUT /lists/participant/entries/0", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		z.mu.Lock()
		z.bit = map[string]int{"0": 0, "1": 1}[string(b)]
		v := z.bit
		z.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]int{"index": 0, "value": v, "version": 2})
	})
	mux.HandleFunc("POST /internal/retire", func(w http.ResponseWriter, r *http.Request) {
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		z.mu.Lock()
		z.retired = append(z.retired, in["actor"]+"/"+in["scenarioId"]+"/"+in["requestId"])
		z.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"route": in["route"], "retired": []string{"t1"}})
	})
	mux.HandleFunc("POST /internal/acquire", func(w http.ResponseWriter, _ *http.Request) {
		if z.acquire == http.StatusConflict {
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"route":"participant-reader","outcome":"refused","code":"CRED-OUTCOME-NOT-VERIFIED","cause":"CRED-REVOKED"}`)
			return
		}
		_, _ = io.WriteString(w, `{"route":"participant-reader","outcome":"activated","tokenId":"t2"}`)
	})
	return mux
}

type revHarness struct {
	*harness
	z        *zone
	verifier *if03fixture.Fixture
}

// fixtureVerifier reads the fixture at each call, so a test can switch its status.
type fixtureVerifier struct{ f *if03fixture.Fixture }

func (v fixtureVerifier) Outcome(ctx context.Context, ch connectorclient.Challenge) (string, error) {
	return v.f.Outcome(ctx, ch)
}

func newRevHarness(t *testing.T) *revHarness {
	t.Helper()
	issuerKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	outcomeKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	z := &zone{key: issuerKey, acquire: http.StatusOK}
	up := httptest.NewServer(z.handler())
	t.Cleanup(up.Close)
	z.base = up.URL
	v := &if03fixture.Fixture{Issuer: outcomeIss, Kid: outcomeKid, Key: outcomeKey, Claims: if03.Claims{Role: "participant", Entitlement: "read"}}
	h := &revHarness{harness: &harness{t: t, led: newMemLedger(), be: &backends{}}, z: z, verifier: v}
	s := &server{
		ledger: h.led, logger: slog.New(slog.NewJSONHandler(io.Discard, nil)), now: time.Now,
		bearer: func() (string, error) { return testBearer, nil },
		steps: steps{client: up.Client(), minStatusSeconds: 60, poll: time.Millisecond, bootstrapTimeout: time.Second,
			sleep: func(context.Context, time.Duration) error { return nil },
			revocation: &revocation{
				profile: testRoute, statusBase: up.URL, listName: "participant", listIndex: 0, issuer: testIssuer,
				issuerKeys:  if03.Issuers{testIssuer: {testKid: &issuerKey.PublicKey}},
				outcomeKeys: if03.Issuers{outcomeIss: {outcomeKid: &outcomeKey.PublicKey}},
				verifier:    fixtureVerifier{v}, probeAudience: testAudience, tokenStore: up.URL, route: testRoute,
				newChallenge: randomChallenge, now: time.Now,
			}},
	}
	h.srv = httptest.NewServer(s.routes())
	t.Cleanup(h.srv.Close)
	return h
}

func TestRevokeSequence(t *testing.T) {
	h := newRevHarness(t)
	for i, st := range []struct {
		step, value string
		want        any
	}{
		{"read-status", "", 0.0},
		{"publish-status", "1", 1.0},
		{"read-status", "", 1.0},
		{"retire-fixture-token", `"participant-reader"`, true},
	} {
		s, a := h.post(st.step, envelope("v"+mustJSON(i), 1, st.value), testBearer)
		if s != 200 || mustJSON(a.Value) != mustJSON(st.want) {
			t.Fatalf("%s: %d %+v, want %v", st.step, s, a, st.want)
		}
	}
	if len(h.z.retired) != 1 || h.z.retired[0] != "op1/scn-1/v3" {
		t.Fatalf("retirement carried %v, want the operator, scenario and request ids", h.z.retired)
	}
	h.verifier.Status, h.verifier.ReasonCode = "revoked", if03.CodeRevoked
	if s, a := h.post("verify-revocation", envelope("v9", 1, ""), testBearer); s != 200 || a.Value != "revoked" {
		t.Fatalf("verify-revocation: %d %+v", s, a)
	}
	h.z.acquire = http.StatusConflict
	if s, a := h.post("acquire-route", envelope("v10", 1, ""), testBearer); s != 200 ||
		!jsonEqual(a.Value, `{"outcome":"refused","code":"CRED-OUTCOME-NOT-VERIFIED","cause":"CRED-REVOKED"}`) {
		t.Fatalf("acquire-route: %d %+v", s, a)
	}
}

func TestVerifyRevocationAnswers(t *testing.T) {
	h := newRevHarness(t)
	if s, a := h.post("verify-revocation", envelope("w1", 1, ""), testBearer); s != 200 || a.Value != "verified" {
		t.Fatalf("verified outcome: %d %+v", s, a)
	}
	h.verifier.Status, h.verifier.ReasonCode = "revoked", "CRED-EXPIRED"
	if s, a := h.post("verify-revocation", envelope("w2", 1, ""), testBearer); s != 502 || a.Error.Code != codeFailed {
		t.Fatalf("not verified for another cause: %d %+v, want 502 failure", s, a)
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	h.verifier.Status, h.verifier.ReasonCode, h.verifier.Key = "revoked", if03.CodeRevoked, other
	if s, a := h.post("verify-revocation", envelope("w3", 1, ""), testBearer); s != 502 || a.Error.Code != codeFailed {
		t.Fatalf("outcome signed by another key: %d %+v, want 502 failure", s, a)
	}
}

func TestRevocationInputsAreFixed(t *testing.T) {
	h := newRevHarness(t)
	for i, c := range []struct{ step, value string }{
		{"publish-status", "2"}, {"publish-status", `"1"`}, {"retire-fixture-token", `"participant-writer"`},
		{"retire-fixture-token", `1`},
	} {
		if s, a := h.post(c.step, envelope("x"+mustJSON(i), 1, c.value), testBearer); s != 400 || a.Error.Code != codeInvalid {
			t.Fatalf("%s %s: %d %+v, want 400", c.step, c.value, s, a)
		}
	}
	if len(h.z.retired) != 0 {
		t.Fatal("a refused profile reached the token store")
	}
}

func TestReadStatusChecksTheList(t *testing.T) {
	h := newRevHarness(t)
	h.z.signWrong = true
	if s, a := h.post("read-status", envelope("y1", 1, ""), testBearer); s != 502 || !strings.Contains(a.Error.Detail, "does not verify") {
		t.Fatalf("list signed by another key: %d %+v", s, a)
	}
}
