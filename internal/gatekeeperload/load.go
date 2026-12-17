package gatekeeperload

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/tsabundle"
)

// Loader keeps Gatekeeper on the policy the TSA has active.
type Loader struct {
	Source string // the bundle sidecar's source URL
	HTTP   *http.Client
	API    *API
	// Constraint is the constraint's spec: what the policy is asked about, and what a refusal does.
	Constraint json.RawMessage
	// Webhooks is how many Gatekeeper webhook pods must enforce a revision before it counts as loaded.
	Webhooks int
	Log      *slog.Logger

	loaded atomic.Value // string: the revision Gatekeeper enforces and the TSA has active, "" when not so
	failed struct {
		bundle string
		at     time.Time
	}
}

// Timings, shortened by the tests.
var (
	// LoadWindow bounds the wait for Gatekeeper to report what was applied.
	LoadWindow = 60 * time.Second
	// RetryFailedAfter is how long a bundle Gatekeeper refused is left alone.
	RetryFailedAfter = 5 * time.Minute
	pause            = 500 * time.Millisecond
)

// Loaded is the revision that is active in the TSA and enforced by Gatekeeper, "" when there is none.
func (l *Loader) Loaded() string { v, _ := l.loaded.Load().(string); return v }

// Run syncs every poll until ctx ends.
func (l *Loader) Run(ctx context.Context, poll time.Duration) {
	for {
		if err := l.Sync(ctx); err != nil && ctx.Err() == nil {
			l.Log.Error("policy not loaded", "reason", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(poll):
		}
	}
}

// Sync reads the active policy from the TSA and has Gatekeeper enforce it. Both objects are applied
// every time, so a change made beside the loader is taken back. On any failure Gatekeeper is left with,
// or given back, the last policy it accepted; nothing is ever removed.
func (l *Loader) Sync(ctx context.Context) (err error) {
	defer func() {
		if err != nil {
			l.loaded.Store("")
		}
	}()
	source, err := l.read(ctx)
	if err != nil {
		return err
	}
	if source.Bundle == l.failed.bundle && time.Since(l.failed.at) < RetryFailedAfter {
		return fmt.Errorf("revision %s was refused by Gatekeeper at %s; tried again after %s", source.Version, l.failed.at.UTC().Format(time.RFC3339), RetryFailedAfter)
	}
	template, err := Template(source)
	if err != nil {
		return err
	}
	constraint, err := Constraint(source.Coordinates, l.Constraint)
	if err != nil {
		return err
	}
	before, err := l.API.get(ctx, template)
	if err != nil && !errors.Is(err, errNotFound) {
		return err
	}
	if err := l.settle(ctx, template, func(o object) error { return l.accepted(o, "errors") }); err != nil {
		l.failed.bundle, l.failed.at = source.Bundle, time.Now()
		return errors.Join(fmt.Errorf("revision %s: %w", source.Version, err), l.restore(ctx, before))
	}
	if err := l.settle(ctx, constraint, func(o object) error { return l.accepted(o, "enforced") }); err != nil {
		return fmt.Errorf("revision %s, the constraint: %w", source.Version, err)
	}
	if was := l.Loaded(); was != source.Version {
		l.Log.Info("policy loaded", "policy", source.Repository+"/"+source.Group+"/"+source.Name, "bundle", source.Bundle, "revision", source.Version, "previous_revision", revision(before))
		l.loaded.Store(source.Version)
	}
	return nil
}

// read gets the active policy's source from the TSA pod.
func (l *Loader) read(ctx context.Context) (tsabundle.Source, error) {
	var s tsabundle.Source
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, l.Source, nil)
	if err != nil {
		return s, err
	}
	resp, err := l.HTTP.Do(req)
	if err != nil {
		return s, errors.New("the TSA policy service did not answer")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return s, fmt.Errorf("the TSA policy service answered %d", resp.StatusCode)
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&s) != nil || s.Coordinates.Validate() != nil || s.Rego == "" || s.Bundle == "" {
		return s, errors.New("the TSA policy service answered without a policy")
	}
	return s, nil
}

// errPending: Gatekeeper has not reported on the applied object yet.
var errPending = errors.New("Gatekeeper did not report it in time")

// settle applies o and waits until done says Gatekeeper took it; any error of done but errPending ends
// the wait. The kind of a constraint exists only a moment after its template: until then, not found.
func (l *Loader) settle(ctx context.Context, o object, done func(object) error) error {
	deadline := time.Now().Add(LoadWindow)
	for {
		now, err := l.API.apply(ctx, o)
		if err == nil {
			err = done(now)
		}
		if err == nil {
			return nil
		}
		if !errors.Is(err, errPending) && !errors.Is(err, errNotFound) {
			return err
		}
		if !time.Now().Before(deadline) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(pause):
		}
	}
}

// status is what each Gatekeeper pod reports of a template or a constraint.
type status struct {
	Metadata struct {
		UID        string
		Generation int64
	}
	Status struct {
		ByPod []struct {
			TemplateUID, ConstraintUID string
			ObservedGeneration         int64
			Operations                 []string
			Enforced                   bool
			Errors                     []struct{ Code, Message string }
		}
	}
}

// accepted: as many webhook pods as configured report this very generation, and none reports an error.
// With "enforced" each of them must also say that it enforces it.
func (l *Loader) accepted(o object, want string) error {
	raw, _ := json.Marshal(o)
	var s status
	if json.Unmarshal(raw, &s) != nil {
		return errPending
	}
	webhooks := 0
	for _, p := range s.Status.ByPod {
		if p.ObservedGeneration != s.Metadata.Generation || p.TemplateUID+p.ConstraintUID != s.Metadata.UID {
			continue
		}
		if len(p.Errors) > 0 {
			return fmt.Errorf("refused by Gatekeeper: %.300s", strings.TrimSpace(p.Errors[0].Code+" "+p.Errors[0].Message))
		}
		if slices.Contains(p.Operations, "webhook") && (want != "enforced" || p.Enforced) {
			webhooks++
		}
	}
	if webhooks < l.Webhooks {
		return errPending
	}
	return nil
}

func revision(template object) string {
	meta, _ := template["metadata"].(object)
	annotations, _ := meta["annotations"].(object)
	rev, _ := annotations[RevisionAnnotation].(string)
	return rev
}

// restore gives Gatekeeper back the template it had before, when that was one of this loader.
func (l *Loader) restore(ctx context.Context, before object) error {
	if revision(before) == "" {
		return nil
	}
	meta := before["metadata"].(object)
	annotations := object{}
	for k, v := range meta["annotations"].(object) {
		if strings.HasPrefix(k, "ztd.facis.io/") || k == "description" {
			annotations[k] = v
		}
	}
	previous := object{"apiVersion": before["apiVersion"], "kind": before["kind"], "spec": before["spec"],
		"metadata": object{"name": meta["name"], "annotations": annotations}}
	if err := l.settle(ctx, previous, func(o object) error { return l.accepted(o, "errors") }); err != nil {
		return fmt.Errorf("the previous policy, revision %s, was not restored: %w", revision(before), err)
	}
	l.Log.Info("previous policy restored", "revision", revision(before))
	return nil
}
