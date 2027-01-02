package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/connectorclient"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/if03/if03fixture"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/verificationclient"
)

const (
	// presentClientID is the client of every outcome /internal/present returns, whatever the request:
	// it is registered at no Connector, which refuses an outcome of another client, so the outcome
	// buys no token.
	presentClientID = "scenario-hooks-probe"
	presentValidity = 60 * time.Second
)

type presentBody struct {
	Route     string `json:"route"`
	Challenge string `json:"challenge"`
	Audience  string `json:"audience"`
}

// handlePresent presents the named route's credential to the verification service for the caller's
// challenge and returns the signed outcome, verified or not, for the caller to check: nothing is
// acquired, activated or retired. It admits the callers of /internal/acquire, whose acquisitions
// present the same credential; the scenario-hook runner has no holder key where the credential is
// bound to the organisational wallet's.
func (s *Server) handlePresent(w http.ResponseWriter, r *http.Request) {
	c, err := s.callers.Authenticate(r)
	if err != nil || !slices.Contains(s.cfg.AcquireCallers, c.SPIFFEID) {
		s.refuse(w, r, http.StatusForbidden, "TOK-CALLER-DENIED")
		return
	}
	var req presentBody
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRetireBody))
	dec.DisallowUnknownFields()
	err = dec.Decode(&req)
	if err != nil || dec.Decode(&struct{}{}) != io.EOF || req.Route == "" || len(req.Route) > maxRetireFieldLn ||
		len(req.Challenge) < 32 || len(req.Challenge) > maxRetireFieldLn || !absoluteURL(req.Audience) {
		s.refuse(w, r, http.StatusUnprocessableEntity, "TOK-REQUEST-INVALID")
		return
	}
	var source connectorclient.OutcomeSource
	if s.cfg.Acquisition != nil {
		source = s.cfg.Acquisition.Routes[req.Route].Outcomes
	}
	// A fixture signs its outcome itself: no credential is presented.
	if _, fixture := source.(if03fixture.Fixture); source == nil || fixture {
		s.refuse(w, r, http.StatusNotFound, "TOK-ROUTE-UNKNOWN")
		return
	}
	outcome, err := source.Outcome(r.Context(), connectorclient.Challenge{Value: req.Challenge, ClientID: presentClientID,
		Audience: req.Audience, ExpiresAt: s.now().Add(presentValidity)})
	if err != nil {
		s.log.ErrorContext(r.Context(), "presentation failed", "route", req.Route, "caller", c.SPIFFEID, "stage", verificationclient.Stage(err))
		s.refuse(w, r, http.StatusServiceUnavailable, "TOK-PRESENTATION-FAILED")
		return
	}
	s.log.InfoContext(r.Context(), "credential presented", "route", req.Route, "caller", c.SPIFFEID)
	writeJSON(w, http.StatusOK, map[string]string{"route": req.Route, "outcome": outcome})
}

func absoluteURL(v string) bool {
	u, err := url.Parse(v)
	return err == nil && len(v) <= maxRetireFieldLn && (u.Scheme == "https" || u.Scheme == "http") && u.Host != ""
}
