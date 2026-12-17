package tsabundle

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
)

// Source is the active policy as the TSA holds it: what an enforcement point that runs Rego itself
// loads. The version of its coordinates is the bundle's revision.
type Source struct {
	Coordinates
	Bundle string          `json:"bundle"`
	Rego   string          `json:"rego"`
	Data   json.RawMessage `json:"data"`
}

// SourcePath is the sidecar's path of the active policy's source.
func (c Coordinates) SourcePath() string {
	return "/policy/" + c.Repository + "/" + c.Group + "/" + c.Name + "/" + c.Version + "/source"
}

// Source reads the active revision's Rego and data from the TSA. They are handed out only if they are
// the verified bundle's: the TSA checks no signature after the import, the sidecar keeps the bundle.
func (s *Syncer) Source(ctx context.Context) (Source, error) {
	rev := s.Active()
	if rev == "" {
		return Source{}, errors.New("no verified policy bundle is active")
	}
	s.mu.Lock()
	entry := s.l.Revisions[rev]
	outer, err := os.ReadFile(s.bundleFile(rev))
	s.mu.Unlock()
	if err != nil || entry == nil {
		return Source{}, fmt.Errorf("the bundle of revision %s is not kept", rev)
	}
	bundle, err := contents(outer, Expect{Key: s.Key, Coordinates: s.Policy, Revision: rev})
	if err != nil {
		return Source{}, err
	}
	policies, err := s.list(ctx, "&locked=false&rego=true&data=true")
	if err != nil {
		return Source{}, fmt.Errorf("tsa policies unreadable: %w", err)
	}
	for _, p := range policies {
		if p.Version != rev || p.Locked {
			continue
		}
		var data bytes.Buffer
		if p.Rego != string(bundle["policy.rego"]) || p.Data != string(bundle["data.json"]) || json.Compact(&data, []byte(p.Data)) != nil {
			return Source{}, fmt.Errorf("the tsa holds revision %s with other content than its signed bundle", rev)
		}
		return Source{s.Policy.At(rev), entry.Ref, p.Rego, data.Bytes()}, nil
	}
	return Source{}, fmt.Errorf("the tsa does not hold revision %s", rev)
}

// ServeSource answers with the active policy's source.
func (s *Syncer) ServeSource() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		source, err := s.Source(r.Context())
		if err != nil {
			s.Log.Error("policy source refused", "active_revision", s.Active(), "reason", err.Error())
			http.Error(w, "policy source unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(source)
	})
}
