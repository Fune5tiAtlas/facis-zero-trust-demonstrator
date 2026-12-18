package gatekeeperload

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"reflect"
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
	last   string       // the revision last logged as loaded
	// held is the last policy Gatekeeper confirmed in force, nil until there is one. It is what the loader
	// goes back to when Gatekeeper does not confirm the next. The template in force carries it too
	// (ConfirmedAnnotation), for the loader after this one.
	held   *loadable
	failed struct {
		bundle, why string
		at          time.Time
	}
	// stored is each object's spec as the API server stored it when the loader last wrote all of it.
	stored map[string]storedSpec
}

// loadable is one policy of the TSA, ready for Gatekeeper.
type loadable struct {
	tsabundle.Source
	template, constraint, candidate object
}

// same: one policy, by the bundle it came from and by what Gatekeeper is given of it.
func (p *loadable) same(o *loadable) bool {
	return o != nil && p.Bundle == o.Bundle && reflect.DeepEqual(p.template["spec"], o.template["spec"])
}

// confirmed is what ConfirmedAnnotation holds of a policy.
type confirmed struct{ Bundle, Revision, Rego string }

// maxConfirmed is what a policy may take in ConfirmedAnnotation: of the 256 KiB the API server allows for all
// the annotations of an object, with room for the others.
const maxConfirmed = 200 << 10

// asConfirmed is p as ConfirmedAnnotation holds it.
func (p *loadable) asConfirmed() string {
	rego, _ := p.template["spec"].(object)["targets"].([]any)[0].(object)["rego"].(string)
	raw, _ := json.Marshal(confirmed{p.Bundle, p.Version, rego})
	return string(raw)
}

// names writes into p's template which policy was the last one confirmed.
func (p *loadable) names(last *loadable) {
	p.template["metadata"].(object)["annotations"].(object)[ConfirmedAnnotation] = last.asConfirmed()
}

type storedSpec struct{ wanted, stored any }

// Timings, shortened by the tests.
var (
	// LoadWindow bounds the wait for Gatekeeper to report what was applied.
	LoadWindow = 60 * time.Second
	// RetryFailedAfter is how long a bundle Gatekeeper refused, or did not confirm in force, is left alone.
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

// Sync reads the active policy from the TSA and has Gatekeeper enforce it. A policy new to this loader
// is first given to Gatekeeper as a candidate, a template no constraint uses: one Gatekeeper refuses
// never reaches the template in force. The last policy Gatekeeper confirmed is kept until it confirms the
// new one in force, and given back when it does not, also by a loader started in between, before it asks the
// TSA: the cluster holds it. Template and constraint are written every time, whatever the TSA answers, so a
// change made beside the loader is taken back; nothing is ever removed.
func (l *Loader) Sync(ctx context.Context) (err error) {
	defer func() {
		if err != nil {
			l.loaded.Store("")
		}
	}()
	next, err := l.next(ctx)
	if err == nil && !next.same(l.held) {
		if l.held != nil {
			next.names(l.held)
		}
		err = l.settle(ctx, nil, next.template, next.constraint)
		switch {
		case err == nil:
			next.names(next)
			l.held = next
		case l.held != nil && ctx.Err() == nil:
			l.putOff(next.Source, "not confirmed in force", err)
			err = fmt.Errorf("revision %s: not confirmed in force: %w", next.Version, err)
		}
	}
	if l.held == nil {
		return err
	}
	if err := errors.Join(err, l.settle(ctx, nil, l.held.template, l.held.constraint)); err != nil {
		return err
	}
	if l.Loaded() != next.Version {
		var spec struct{ EnforcementAction string }
		_ = json.Unmarshal(l.Constraint, &spec)
		l.Log.Info("policy loaded", "policy", next.Repository+"/"+next.Group+"/"+next.Name, "bundle", next.Bundle, "revision", next.Version,
			"previous_revision", l.last, "action", spec.EnforcementAction)
		l.last = next.Version
		l.loaded.Store(next.Version)
	}
	return nil
}

// next is the policy the TSA has active, when Gatekeeper takes it.
func (l *Loader) next(ctx context.Context) (*loadable, error) {
	of, err := tsabundle.SourceCoordinates(l.Source)
	if err != nil {
		return nil, err
	}
	// What was last confirmed is on the cluster, and it is put back before the TSA is asked: whatever the TSA
	// answers, whether it answers, and however long it takes to. Sync writes it again and waits for Gatekeeper.
	if l.held == nil {
		if l.held, err = l.lastConfirmed(ctx, of); err != nil {
			return nil, fmt.Errorf("the last confirmed policy: %w", err)
		}
		if l.held != nil {
			_, _ = l.write(ctx, l.held.template)
			_, _ = l.write(ctx, l.held.constraint)
		}
	}
	source, err := l.read(ctx)
	if err != nil {
		return nil, err
	}
	if source.At(of.Version) != of {
		return nil, errors.New("the TSA policy service answered with another policy")
	}
	if source.Bundle == l.failed.bundle && time.Since(l.failed.at) < RetryFailedAfter {
		return nil, fmt.Errorf("revision %s was %s at %s; tried again after %s", source.Version, l.failed.why, l.failed.at.UTC().Format(time.RFC3339), RetryFailedAfter)
	}
	p := &loadable{Source: source}
	if p.template, err = Template(source); err != nil {
		return nil, err
	}
	if n := len(p.asConfirmed()); n > maxConfirmed {
		return nil, fmt.Errorf("revision %s is too large to load: %d bytes, of at most %d", source.Version, n, maxConfirmed)
	}
	if p.constraint, err = Constraint(source.Coordinates, l.Constraint); err != nil {
		return nil, err
	}
	if p.same(l.held) {
		return p, nil
	}
	if p.candidate, err = Candidate(source); err != nil {
		return nil, err
	}
	// From here on what Gatekeeper enforces is not what the TSA has active, and it stays in force.
	l.loaded.Store("")
	var inForce []object
	if l.held != nil {
		inForce = []object{l.held.template, l.held.constraint}
	}
	if err := l.settle(ctx, inForce, p.candidate); err != nil {
		var refused refusal
		if errors.As(err, &refused) {
			l.putOff(source, "refused", err)
		}
		return nil, fmt.Errorf("revision %s: %w", source.Version, err)
	}
	return p, nil
}

// lastConfirmed is the policy the policy's template in force names as the last one confirmed, nil when there is
// none. It is only what to go back to: what the TSA has active is loaded as the TSA holds it.
func (l *Loader) lastConfirmed(ctx context.Context, of tsabundle.Coordinates) (*loadable, error) {
	kind, err := Kind(of)
	if err != nil {
		return nil, err
	}
	now, err := l.API.get(ctx, template(tsabundle.Source{Coordinates: of}, kind, ""))
	if errors.Is(err, errNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	meta, _ := now["metadata"].(object)
	annotations, _ := meta["annotations"].(object)
	raw, _ := annotations[ConfirmedAnnotation].(string)
	var c confirmed
	if json.Unmarshal([]byte(raw), &c) != nil || c.Bundle == "" || c.Rego == "" {
		return nil, nil
	}
	last := &loadable{Source: tsabundle.Source{Coordinates: of.At(c.Revision), Bundle: c.Bundle}}
	if last.constraint, err = Constraint(of, l.Constraint); err != nil {
		return nil, err
	}
	last.template = template(last.Source, kind, c.Rego)
	last.names(last)
	l.Log.Info("last confirmed policy found", "bundle", c.Bundle, "revision", c.Revision)
	return last, nil
}

// putOff leaves a bundle alone for a while, so that the policy in force does not change back and forth.
func (l *Loader) putOff(s tsabundle.Source, why string, err error) {
	l.failed.bundle, l.failed.why, l.failed.at = s.Bundle, why, time.Now()
	l.Log.Error("policy "+why, "bundle", s.Bundle, "revision", s.Version, "reason", err.Error())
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
	if json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&s) != nil || s.Validate() != nil || s.Rego == "" || s.Bundle == "" {
		return s, errors.New("the TSA policy service answered without a policy")
	}
	return s, nil
}

// errPending: Gatekeeper has not reported on what was written yet.
var errPending = errors.New("no report by Gatekeeper's webhook pods in time")

// refusal is Gatekeeper's own error on a policy, as opposed to one it never gave an answer on.
type refusal string

func (r refusal) Error() string { return "refused by Gatekeeper: " + string(r) }

// settle writes the objects until Gatekeeper reports that it took them all; an error other than
// errPending ends the wait. The kind of a constraint exists only a moment after its template: until
// then, not found. What is in force beside them is written as often, and not waited for.
func (l *Loader) settle(ctx context.Context, inForce []object, objects ...object) error {
	deadline := time.Now().Add(LoadWindow)
	for {
		var all error
		wait := time.Now().Before(deadline)
		for _, o := range inForce {
			_, _ = l.write(ctx, o)
		}
		for _, o := range objects {
			now, err := l.write(ctx, o)
			if err == nil {
				err = l.taken(now)
			}
			all = errors.Join(all, err)
			wait = wait && (err == nil || errors.Is(err, errPending) || errors.Is(err, errNotFound))
		}
		if all == nil || !wait {
			return all
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(pause):
		}
	}
}

// write makes the object's spec what o says and nothing more. An apply takes back the fields it names
// and leaves the ones somebody else added, such as one more exclusion in a constraint's match; when the
// spec is not the one the API server stored for o, the whole of it is replaced.
func (l *Loader) write(ctx context.Context, o object) (object, error) {
	now, err := l.API.apply(ctx, o)
	if err != nil {
		return nil, err
	}
	known := l.stored[path(o)]
	if known.wanted != nil && reflect.DeepEqual(known.wanted, o["spec"]) && reflect.DeepEqual(known.stored, now["spec"]) {
		return now, nil
	}
	if now, err = l.API.replaceSpec(ctx, o); err != nil {
		return nil, err
	}
	if l.stored == nil {
		l.stored = map[string]storedSpec{}
	}
	l.stored[path(o)] = storedSpec{wanted: o["spec"], stored: now["spec"]}
	return now, nil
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

// taken: as many webhook pods as configured report this very generation, and none reports an error. Of a
// constraint each of them must also say that it enforces it.
func (l *Loader) taken(o object) error {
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
			return refusal(fmt.Sprintf("%.300s", strings.TrimSpace(p.Errors[0].Code+" "+p.Errors[0].Message)))
		}
		if slices.Contains(p.Operations, "webhook") && (o["kind"] == "ConstraintTemplate" || p.Enforced) {
			webhooks++
		}
	}
	if webhooks < l.Webhooks {
		return errPending
	}
	return nil
}
