package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/connectorclient"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/if03/if03fixture"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/services/token-store/internal/acquire"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/services/token-store/internal/testsupport"
)

type stubOutcomes struct {
	got   connectorclient.Challenge
	calls int
	err   error
}

func (s *stubOutcomes) Outcome(_ context.Context, ch connectorclient.Challenge) (string, error) {
	s.got = ch
	s.calls++
	return "signed.outcome.jws", s.err
}

func TestPresentAnswersTheSignedOutcomeForTheProbeClientOnly(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	source, stub, log := &stubOutcomes{}, &stubAcquirer{}, &testsupport.Buffer{}
	s := &Server{
		cfg: Config{PresentCallers: []string{hooksPrincipal}, AcquireCallers: []string{"spiffe://zone-a.test/ns/ztd-data/sa/acquirer"},
			RetireCallers: []string{"spiffe://zone-a.test/ns/ztd-data/sa/other"},
			Acquisition: &acquire.Loaded{Routes: map[string]acquire.Route{
				"reader": {Name: "reader", ClientID: "store-route-reader", Audience: "aud", Outcomes: source}, "bare": {Name: "bare"},
				"fixture": {Name: "fixture", Outcomes: if03fixture.Fixture{}}}}},
		log: testLogger(log), callers: headerCaller{}, now: func() time.Time { return now }, acquirer: stub,
	}
	h := s.apiRoutes()
	post := func(caller, body string) (int, map[string]any) {
		req := httptest.NewRequest(http.MethodPost, "/internal/present", strings.NewReader(body))
		if caller != "" {
			req.Header.Set("X-Test-Caller", caller)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	challenge := strings.Repeat("c", 43)
	body := `{"route":"reader","challenge":"` + challenge + `","audience":"https://hooks.test/probe"}`

	for _, c := range []struct {
		name, caller, body string
		status             int
		code               string
	}{
		{"no caller", "", body, http.StatusForbidden, "TOK-CALLER-DENIED"},
		{"a retire caller", "spiffe://zone-a.test/ns/ztd-data/sa/other", body, http.StatusForbidden, "TOK-CALLER-DENIED"},
		{"an acquire caller", "spiffe://zone-a.test/ns/ztd-data/sa/acquirer", body, http.StatusForbidden, "TOK-CALLER-DENIED"},
		{"an unknown route", hooksPrincipal, strings.Replace(body, "reader", "nope", 1), http.StatusNotFound, "TOK-ROUTE-UNKNOWN"},
		{"a route that presents nothing", hooksPrincipal, strings.Replace(body, "reader", "bare", 1), http.StatusNotFound, "TOK-ROUTE-UNKNOWN"},
		{"a route whose outcomes a fixture signs", hooksPrincipal, strings.Replace(body, "reader", "fixture", 1), http.StatusNotFound, "TOK-ROUTE-UNKNOWN"},
		{"a client of the caller's choice", hooksPrincipal, strings.Replace(body, "{", `{"clientId":"store-route-reader",`, 1), http.StatusUnprocessableEntity, "TOK-REQUEST-INVALID"},
		{"a short challenge", hooksPrincipal, strings.Replace(body, challenge, "c", 1), http.StatusUnprocessableEntity, "TOK-REQUEST-INVALID"},
		{"no audience", hooksPrincipal, strings.Replace(body, "https://hooks.test/probe", "", 1), http.StatusUnprocessableEntity, "TOK-REQUEST-INVALID"},
		{"trailing data", hooksPrincipal, body + "{}", http.StatusUnprocessableEntity, "TOK-REQUEST-INVALID"},
	} {
		if status, out := post(c.caller, c.body); status != c.status || out["reason_code"] != c.code {
			t.Errorf("%s: %d %v; want %d %s", c.name, status, out, c.status, c.code)
		}
	}
	if source.calls != 0 {
		t.Fatalf("a refused request presented %d times", source.calls)
	}

	status, out := post(hooksPrincipal, body)
	want := connectorclient.Challenge{Value: challenge, ClientID: "scenario-hooks-probe", Audience: "https://hooks.test/probe", ExpiresAt: now.Add(time.Minute)}
	if status != http.StatusOK || out["outcome"] != "signed.outcome.jws" || out["route"] != "reader" || source.got != want {
		t.Fatalf("presented: %d %v for %+v; want 200 for %+v", status, out, source.got, want)
	}
	if stub.route != "" {
		t.Fatal("a presentation ran an acquisition")
	}
	if strings.Contains(log.String(), "signed.outcome.jws") || strings.Contains(log.String(), challenge) {
		t.Fatal("the log carries the outcome or the challenge")
	}

	source.err = errors.New("down")
	if status, out := post(hooksPrincipal, body); status != http.StatusServiceUnavailable || out["reason_code"] != "TOK-PRESENTATION-FAILED" {
		t.Fatalf("a failed presentation: %d %v; want 503", status, out)
	}
}
