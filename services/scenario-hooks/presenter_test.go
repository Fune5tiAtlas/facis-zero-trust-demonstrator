package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/connectorclient"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/if03"
)

// The token store presents: the runner sends the route, a fresh challenge and the audience, and judges
// the signed outcome itself, as when it presents.
func TestVerifyRevocationThroughTheTokenStore(t *testing.T) {
	h := newRevHarness(t)
	status, asked, client := http.StatusOK, []map[string]string{}, probeClientID
	store := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]string
		_ = json.NewDecoder(r.Body).Decode(&req)
		asked = append(asked, req)
		if r.Method != http.MethodPost || r.URL.Path != "/internal/present" {
			t.Errorf("the runner asked %s %s", r.Method, r.URL.Path)
		}
		if status != http.StatusOK {
			w.WriteHeader(status)
			_, _ = io.WriteString(w, `{"reason_code":"TOK-PRESENTATION-FAILED"}`)
			return
		}
		jws, err := h.verifier.Outcome(r.Context(), connectorclient.Challenge{Value: req["challenge"], ClientID: client, Audience: req["audience"]})
		if err != nil {
			t.Error(err)
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"route": req["route"], "outcome": jws})
	}))
	defer store.Close()
	h.rev.verifier = storePresenter{client: store.Client(), tokenStore: store.URL, route: testRoute}

	if s, a := h.post("verify-revocation", envelope("p1", 1, ""), testBearer); s != 200 || a.Value != "verified" {
		t.Fatalf("a valid credential: %d %+v", s, a)
	}
	h.verifier.status, h.verifier.reasonCode = "revoked", if03.CodeRevoked
	if s, a := h.post("verify-revocation", envelope("p2", 1, ""), testBearer); s != 200 || a.Value != "revoked" {
		t.Fatalf("a revoked credential: %d %+v", s, a)
	}
	if len(asked) != 2 || asked[0]["route"] != testRoute || asked[0]["audience"] != testAudience || asked[0]["challenge"] == asked[1]["challenge"] {
		t.Fatalf("asked %v: want the route, the audience and a fresh challenge each time", asked)
	}
	client = "another-client"
	if s, a := h.post("verify-revocation", envelope("p3", 1, ""), testBearer); s != http.StatusBadGateway || a.Value != nil {
		t.Fatalf("an outcome for another client: %d %+v; want a failed step", s, a)
	}
	status = http.StatusServiceUnavailable
	if s, a := h.post("verify-revocation", envelope("p4", 1, ""), testBearer); s != http.StatusBadGateway || a.Value != nil || a.Error == nil || a.Error.Reason != "TOK-PRESENTATION-FAILED" {
		t.Fatalf("a presentation the store could not make: %d %+v; want a failed step with the store's reason", s, a)
	}
}

func TestPresenterTakesExactlyItsOwnSettings(t *testing.T) {
	base := []string{"--tls-cert-file", "c", "--tls-key-file", "k", "--bearer-file", "b", "--database-url", "d",
		"--participant-url", "http://p", "--resource-url", "http://r"}
	common := append(base[:len(base):len(base)], "--profile", "p", "--status-list-url", "http://s", "--status-list-name", "l", "--status-list-index", "0",
		"--issuer", "https://i", "--issuer-keys-file", "ik", "--outcome-keys-file", "ok", "--holder-credential-file", "hc",
		"--probe-audience", "https://a", "--token-store-url", "http://t", "--route", "r")
	key, verifier := []string{"--holder-key-file", "hk"}, []string{"--verification-url", "http://v"}
	for _, c := range []struct {
		name string
		args [][]string
		ok   bool
	}{
		{"the runner, by default", [][]string{common, key, verifier}, true},
		{"the runner without the key", [][]string{common, verifier}, false},
		{"the runner without the verifier", [][]string{common, key}, false},
		{"neither", [][]string{common}, false},
		{"the store", [][]string{common, {"--presenter", "token-store"}}, true},
		{"the store beside a key", [][]string{common, key, {"--presenter", "token-store"}}, false},
		{"the store beside the verifier", [][]string{common, verifier, {"--presenter", "token-store"}}, false},
		{"the store beside both", [][]string{common, key, verifier, {"--presenter", "token-store"}}, false},
		{"the store alone", [][]string{base, {"--presenter", "token-store"}}, false},
		{"an unknown presenter", [][]string{common, key, verifier, {"--presenter", "wallet"}}, false},
		{"no revocation", [][]string{base}, true},
	} {
		var args []string
		for _, a := range c.args {
			args = append(args, a...)
		}
		_, err := parse(args, func(string) string { return "" }, io.Discard)
		if (err == nil) != c.ok {
			t.Errorf("%s (%s): error %v, want accepted %t", c.name, strings.Join(args[len(base):], " "), err, c.ok)
		}
	}
}
