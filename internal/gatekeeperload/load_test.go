package gatekeeperload

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/tsabundle"
)

var coords = tsabundle.Coordinates{Repository: "policies", Group: "facis", Name: "admission", Version: "1.0"}

const policyDir = "../../policies/tsa/facis/admission/1.0/"

func TestRegoMovesTheBundlesDataIntoTheModule(t *testing.T) {
	for name, c := range map[string]struct{ policy, want, refusal string }{
		"both documents":     {"a := data.bundle.revision\nb := data.config.x", "a := tsa_data.bundle.revision\nb := tsa_data.config.x", ""},
		"a field named data": {"a := input.review.object.data.config", "a := input.review.object.data.config", ""},
		"after a line break": {"a := input.review.object.\n data.config", "a := input.review.object.\n data.config", ""},
		"comments":           {"# data.other, and a \" quote\na := 1", "# data.other, and a \" quote\na := 1", ""},
		"strings":            {"a := \"data.other \\\" data\" b := `data.other`", "a := \"data.other \\\" data\" b := `data.other`", ""},
		"a longer name":      {"my_data.x == data_x", "my_data.x == data_x", ""},
		"another document":   {"a := data.inventory", "", "other than"},
		"the whole":          {"a := data", "", "other than"},
		"by a key":           {`a := data["config"]`, "", "other than"},
		"a longer member":    {"a := data.configuration", "", "other than"},
		"an import":          {"import data.config", "", "other than"},
		"a mock":             {"a := b with data.config as 1", "", "other than"},
		"the loader's name":  {"tsa_data := 1", "", "the loader's"},
		"an open string":     {`a := "data.config`, "", "does not end"},
	} {
		got, err := Rego(c.policy, json.RawMessage(`{"config":{"x":true}}`))
		switch {
		case c.refusal != "":
			if err == nil || !strings.Contains(err.Error(), c.refusal) {
				t.Errorf("%s: %v, want a refusal with %q", name, err, c.refusal)
			}
		case err != nil || got != c.want+"\n\n# The bundle's data.\ntsa_data := {\"config\":{\"x\":true}}\n":
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
	for _, data := range []string{"", "[]", "{", "null"} {
		if _, err := Rego("a := 1", json.RawMessage(data)); err == nil {
			t.Errorf("data %q accepted", data)
		}
	}
}

// cluster is the Kubernetes API with Gatekeeper behind it. An apply leaves the fields it does not name,
// a JSON patch replaces the spec, and the server adds a default to a template. An object gets a new
// generation when its spec changed, and Gatekeeper's webhook pods report it after the next read,
// refusing a template whose Rego holds "refuse me".
type cluster struct {
	mu      sync.Mutex
	objects map[string]object
	writes  int
	pods    int
	slow    bool // Gatekeeper reports nothing new
	down    bool // the API answers 500
	noKind  int  // so many requests come before the API server knows the constraint's kind
	// silent is the revision whose template in force Gatekeeper never reports on; it takes it as a candidate.
	silent string
	// stop is called once the template in force has been written in full as revision stopOn, by apply and by
	// replacing its spec: the loader waiting on it is stopped while none of its requests is on the way.
	stopOn  string
	stop    func()
	written int
}

const (
	templatePath   = "/apis/templates.gatekeeper.sh/v1/constrainttemplates/tsafacisadmission"
	constraintPath = "/apis/constraints.gatekeeper.sh/v1beta1/tsafacisadmission/tsa-facis-admission"
)

func merge(into, from object) object {
	out := object{}
	for k, v := range into {
		out[k] = v
	}
	for k, v := range from {
		a, _ := out[k].(object)
		b, ok := v.(object)
		if ok && a != nil {
			v = merge(a, b)
		}
		out[k] = v
	}
	return out
}

func (c *cluster) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.serve(w, r)
	if c.stop == nil || r.Method != http.MethodPatch || r.URL.Path != templatePath || revision(c.objects[templatePath]) != c.stopOn {
		return
	}
	if c.written++; c.written == 2 {
		c.stop()
		c.stop = nil
	}
}

func (c *cluster) serve(w http.ResponseWriter, r *http.Request) {
	refuse := func(status int, message string) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, `{"message":"`+message+`"}`)
	}
	constraint := strings.HasPrefix(r.URL.Path, "/apis/constraints.gatekeeper.sh/")
	now := c.objects[r.URL.Path]
	switch kind := r.Header.Get("Content-Type"); {
	case c.down:
		refuse(http.StatusInternalServerError, "etcd")
		return
	case r.Header.Get("Authorization") != "Bearer token":
		refuse(http.StatusUnauthorized, "Unauthorized")
		return
	case r.Method == http.MethodGet && r.URL.Path == templatePath:
		if now == nil {
			refuse(http.StatusNotFound, "not found")
			return
		}
		_ = json.NewEncoder(w).Encode(now)
		return
	case r.Method != http.MethodPatch || r.URL.Query().Get("fieldManager") != "tsa-policy-loader":
		refuse(http.StatusBadRequest, "not a write of the loader")
		return
	case constraint && (c.objects[templatePath] == nil || c.noKind > 0):
		// Of a kind it does not know the API server answers in plain text.
		c.noKind--
		http.Error(w, "404 page not found", http.StatusNotFound)
		return
	case now == nil && kind != "application/apply-patch+yaml":
		refuse(http.StatusNotFound, "not found")
		return
	case kind == "application/apply-patch+yaml" && r.URL.Query().Get("force") == "true":
		var o object
		_ = json.NewDecoder(r.Body).Decode(&o)
		if now == nil {
			now = object{"metadata": object{"uid": "uid", "generation": 0.0}}
		}
		merged := merge(now, o)
		annotations, _ := merged["metadata"].(object)["annotations"].(object)
		size := 0
		for k, v := range annotations {
			size += len(k) + len(v.(string))
		}
		if size > 256<<10 {
			refuse(http.StatusUnprocessableEntity, "metadata.annotations: Too long: may not be more than 262144 bytes")
			return
		}
		c.store(r.URL.Path, merged, constraint)
	case kind == "application/json-patch+json":
		var ops []struct {
			Op, Path string
			Value    object
		}
		if json.NewDecoder(r.Body).Decode(&ops) != nil || len(ops) != 1 || ops[0].Op != "replace" || ops[0].Path != "/spec" {
			refuse(http.StatusBadRequest, "another patch")
			return
		}
		o := merge(now, object{})
		o["spec"] = ops[0].Value
		c.store(r.URL.Path, o, constraint)
	default:
		refuse(http.StatusBadRequest, "another write")
		return
	}
	answer := c.objects[r.URL.Path]
	_ = json.NewEncoder(w).Encode(answer)
	if c.silent == "" || r.URL.Path != templatePath || revision(answer) != c.silent {
		c.report(answer, constraint)
	}
}

func (c *cluster) store(path string, o object, constraint bool) {
	if !constraint {
		o["spec"] = merge(o["spec"].(object), object{"crd": object{"spec": object{"validation": object{"legacySchema": false}}}})
	}
	if now := c.objects[path]; now == nil || !reflect.DeepEqual(now["spec"], o["spec"]) {
		meta := merge(o["metadata"].(object), object{})
		meta["generation"] = meta["generation"].(float64) + 1
		o["metadata"] = meta
	}
	c.objects[path] = o
	c.writes++
}

func (c *cluster) report(o object, constraint bool) {
	if c.slow {
		return
	}
	generation := o["metadata"].(object)["generation"]
	spec, _ := json.Marshal(o["spec"])
	pods := []any{object{"observedGeneration": generation, "operations": []any{"audit"}, "templateUID": "uid"}}
	for range c.pods {
		pod := object{"observedGeneration": generation, "operations": []any{"webhook"}}
		if constraint {
			pod["constraintUID"], pod["enforced"] = "uid", true
		} else {
			pod["templateUID"] = "uid"
		}
		if strings.Contains(string(spec), "refuse me") {
			pod["errors"] = []any{object{"code": "ingest_error", "message": "rego_type_error"}}
		}
		pods = append(pods, pod)
	}
	o["status"] = object{"byPod": pods}
}

func (c *cluster) object(path string) object {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.objects[path]
}

func (c *cluster) template() object { return c.object(templatePath) }

// annotate changes the annotations of the template in force as somebody beside the loader would.
func (c *cluster) annotate(change func(annotations object)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	change(c.objects[templatePath]["metadata"].(object)["annotations"].(object))
}

// byHand changes an object's spec as somebody beside the loader would.
func (c *cluster) byHand(path string, spec object) {
	c.mu.Lock()
	defer c.mu.Unlock()
	o := merge(c.objects[path], object{"spec": spec})
	c.store(path, o, path == constraintPath)
}

func revision(template object) string {
	meta, _ := template["metadata"].(object)
	annotations, _ := meta["annotations"].(object)
	rev, _ := annotations[RevisionAnnotation].(string)
	return rev
}

const wantedConstraint = `{"enforcementAction":"deny","match":{"namespaceSelector":{"matchLabels":{"a":"b"}}}}`

type rig struct {
	*Loader
	c      *cluster
	source *tsabundle.Source // what the TSA pod answers; nil: 503
	hang   chan struct{}     // not nil: the TSA pod answers nothing until it is closed
	asked  atomic.Int32      // the requests the TSA pod got
}

func newRig(t *testing.T) *rig {
	t.Helper()
	LoadWindow, pause = 300*time.Millisecond, time.Millisecond
	r := &rig{c: &cluster{objects: map[string]object{}, pods: 2}}
	tsa := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		r.asked.Add(1)
		if r.hang != nil {
			<-r.hang
		}
		if r.source == nil || q.URL.Path != coords.SourcePath() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(r.source)
	}))
	api := httptest.NewServer(r.c)
	t.Cleanup(tsa.Close)
	t.Cleanup(api.Close)
	r.Loader = &Loader{Source: tsa.URL + coords.SourcePath(), HTTP: tsa.Client(), Webhooks: 2, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		API:        &API{Base: api.URL, HTTP: api.Client(), Token: func() (string, error) { return "token\n", nil }},
		Constraint: json.RawMessage(wantedConstraint)}
	return r
}

// policy is the committed policy as the TSA would hold it under a revision, with extra Rego.
func policy(t *testing.T, revision, extra string) *tsabundle.Source {
	t.Helper()
	rego, err := os.ReadFile(policyDir + "policy.rego")
	if err != nil {
		t.Fatal(err)
	}
	return &tsabundle.Source{Coordinates: coords.At(revision), Bundle: "registry/b@sha256:" + revision, Rego: string(rego) + extra,
		Data: json.RawMessage(`{"bundle":{"revision":"` + revision + `"},"config":{"require_run_as_non_root":false}}`)}
}

func TestLoaderFollowsTheTSA(t *testing.T) {
	ctx, r := context.Background(), newRig(t)
	if err := r.Sync(ctx); err == nil || r.Loaded() != "" || r.c.writes != 0 {
		t.Fatalf("without a policy in the TSA: %v, loaded %q, %d writes", err, r.Loaded(), r.c.writes)
	}
	for _, rev := range []string{"v1", "v2"} {
		r.source = policy(t, rev, "")
		if err := r.Sync(ctx); err != nil || r.Loaded() != rev || revision(r.c.template()) != rev {
			t.Fatalf("%s: %v, loaded %q, template of %q", rev, err, r.Loaded(), revision(r.c.template()))
		}
		spec, _ := json.Marshal(r.c.template()["spec"])
		if !strings.Contains(string(spec), `tsa_data := {\"bundle\":{\"revision\":\"`+rev) || !strings.Contains(string(spec), "violation contains") {
			t.Fatalf("%s: the template is not the policy with its data: %s", rev, spec)
		}
	}
	constraint := r.c.object(constraintPath)
	if constraint["kind"] != "TsaFacisAdmission" || constraint["spec"].(object)["enforcementAction"] != "deny" {
		t.Fatalf("constraint: %v", constraint)
	}
	// The TSA gone: what is loaded stays, and is no longer reported as current.
	r.source = nil
	if err := r.Sync(ctx); err == nil || r.Loaded() != "" || revision(r.c.template()) != "v2" {
		t.Fatalf("without the TSA: %v, loaded %q, template of %q", err, r.Loaded(), revision(r.c.template()))
	}
}

// What somebody changes beside the loader is taken back: a field the loader wrote, a field it did not
// write, and with the TSA gone or a refused bundle declared just the same.
func TestLoaderTakesBackWhatOthersChange(t *testing.T) {
	ctx := context.Background()
	for state, change := range map[string]func(*rig){
		"the TSA there":    func(*rig) {},
		"the TSA gone":     func(r *rig) { r.source = nil },
		"a refused bundle": func(r *rig) { r.source = policy(t, "v2", "\n# refuse me\n") },
	} {
		for what, hand := range map[string]struct {
			path string
			spec object
		}{
			"another action":        {constraintPath, object{"enforcementAction": "dryrun"}},
			"an excluded namespace": {constraintPath, object{"match": object{"excludedNamespaces": []any{"*"}}}},
			"one more label":        {constraintPath, object{"match": object{"namespaceSelector": object{"matchLabels": object{"c": "d"}}}}},
			"another policy":        {templatePath, object{"targets": []any{}}},
			"one more field":        {templatePath, object{"crd": object{"spec": object{"names": object{"shortNames": []any{"x"}}}}}},
		} {
			r := newRig(t)
			r.source = policy(t, "v1", "")
			if err := r.Sync(ctx); err != nil {
				t.Fatal(err)
			}
			template, constraint := r.c.template()["spec"], r.c.object(constraintPath)["spec"]
			var wanted any
			_ = json.Unmarshal([]byte(wantedConstraint), &wanted)
			if !reflect.DeepEqual(constraint, wanted) {
				t.Fatalf("the constraint is %v", constraint)
			}
			change(r)
			_ = r.Sync(ctx)
			r.c.byHand(hand.path, hand.spec)
			if reflect.DeepEqual(r.c.template()["spec"], template) && reflect.DeepEqual(r.c.object(constraintPath)["spec"], constraint) {
				t.Fatalf("%s: nothing was changed by hand", what)
			}
			err := r.Sync(ctx)
			if !reflect.DeepEqual(r.c.template()["spec"], template) || !reflect.DeepEqual(r.c.object(constraintPath)["spec"], constraint) {
				t.Errorf("%s, %s: left as it was changed", state, what)
			}
			if (err == nil) != (state == "the TSA there") || (r.Loaded() == "v1") != (err == nil) {
				t.Errorf("%s, %s: %v, loaded %q", state, what, err, r.Loaded())
			}
		}
	}
}

func TestAPolicyGatekeeperRefusesNeverReplacesTheOneInForce(t *testing.T) {
	ctx, r := context.Background(), newRig(t)
	r.source = policy(t, "v1", "")
	if err := r.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	inForce, _ := json.Marshal(r.c.template())
	unchanged := func(when string) {
		t.Helper()
		if now, _ := json.Marshal(r.c.template()); string(now) != string(inForce) {
			t.Fatalf("%s the template in force changed: of %q", when, revision(r.c.template()))
		}
	}
	r.source = policy(t, "v2", "\n# refuse me\n")
	if err := r.Sync(ctx); err == nil || !strings.Contains(err.Error(), "revision v2: refused by Gatekeeper: ingest_error rego_type_error") || r.Loaded() != "" {
		t.Fatalf("a refused policy: %v, loaded %q", err, r.Loaded())
	}
	unchanged("with a refused policy")
	if got := revision(r.c.object(templatePath + "candidate")); got != "v2" {
		t.Fatalf("the candidate is of %q", got)
	}
	// Left alone for a while; another bundle is tried at once.
	r.source.Rego = strings.ReplaceAll(r.source.Rego, "refuse me", "")
	if err := r.Sync(ctx); err == nil || !strings.Contains(err.Error(), "was refused at") {
		t.Fatalf("a refused bundle was tried again at once: %v", err)
	}
	// A loader that starts with a refused bundle declared leaves the policy in force as it is.
	fresh := *r.Loader
	fresh.held, fresh.failed.bundle, fresh.stored = nil, "", nil
	r.source = policy(t, "v2", "\n# refuse me\n")
	if err := fresh.Sync(ctx); err == nil || fresh.Loaded() != "" {
		t.Fatalf("a new loader with a refused policy: %v, loaded %q", err, fresh.Loaded())
	}
	unchanged("with a new loader and a refused policy")
	r.source = policy(t, "v3", "")
	if err := r.Sync(ctx); err != nil || r.Loaded() != "v3" {
		t.Fatalf("the next bundle: %v, loaded %q", err, r.Loaded())
	}
}

// A policy that passed as a candidate and is then not confirmed in force: the last confirmed one is given
// back, and stays until the next is confirmed.
func TestLoaderGivesBackTheLastConfirmedPolicy(t *testing.T) {
	ctx, r := context.Background(), newRig(t)
	for _, rev := range []string{"v1", "v2"} {
		r.source = policy(t, rev, "")
		if err := r.Sync(ctx); err != nil {
			t.Fatal(err)
		}
	}
	confirmed, _ := json.Marshal(r.c.template()["spec"])
	r.c.silent = "v3"
	r.source = policy(t, "v3", "")
	err := r.Sync(ctx)
	if now, _ := json.Marshal(r.c.template()["spec"]); string(now) != string(confirmed) || revision(r.c.template()) != "v2" {
		t.Fatalf("the template in force is of %q, not of the last one confirmed", revision(r.c.template()))
	}
	if err == nil || !strings.Contains(err.Error(), "revision v3: not confirmed in force") || r.Loaded() != "" {
		t.Fatalf("a policy never confirmed: %v, loaded %q", err, r.Loaded())
	}
	// Not back and forth at every poll, and what others change is taken back to the confirmed policy.
	r.c.byHand(templatePath, object{"targets": []any{}})
	if err := r.Sync(ctx); err == nil || !strings.Contains(err.Error(), "tried again after") || revision(r.c.template()) != "v2" {
		t.Fatalf("at the next poll: %v, template of %q", err, revision(r.c.template()))
	}
	if now, _ := json.Marshal(r.c.template()["spec"]); string(now) != string(confirmed) {
		t.Fatal("the confirmed policy was not kept")
	}
	// The TSA back on the confirmed revision is loaded at once; Gatekeeper well again, so is the next.
	r.source = policy(t, "v2", "")
	if err := r.Sync(ctx); err != nil || r.Loaded() != "v2" {
		t.Fatalf("the confirmed policy declared again: %v, loaded %q", err, r.Loaded())
	}
	r.c.silent = ""
	defer func(d time.Duration) { RetryFailedAfter = d }(RetryFailedAfter)
	RetryFailedAfter = 0
	r.source = policy(t, "v3", "")
	if err := r.Sync(ctx); err != nil || r.Loaded() != "v3" || revision(r.c.template()) != "v3" {
		t.Fatalf("Gatekeeper well again: %v, loaded %q, template of %q", err, r.Loaded(), revision(r.c.template()))
	}
}

// A loader stopped while Gatekeeper had not confirmed the next policy leaves that one in force. The loader
// after it finds the last confirmed one on the cluster, and gives it back.
// stoppedHalfWay is a cluster on which v2 was confirmed and v3, written over it, was not: the loader that wrote
// it was stopped while it waited. anew is a loader started after it, and givenBack fails unless v2 is in force again.
func stoppedHalfWay(t *testing.T) (r *rig, anew func() *Loader, givenBack func(when string)) {
	t.Helper()
	ctx := context.Background()
	r = newRig(t)
	anew = func() *Loader {
		l := r.Loader
		return &Loader{Source: l.Source, HTTP: l.HTTP, API: l.API, Constraint: l.Constraint, Webhooks: l.Webhooks, Log: l.Log}
	}
	for _, rev := range []string{"v1", "v2"} {
		r.source = policy(t, rev, "")
		if err := r.Sync(ctx); err != nil {
			t.Fatal(err)
		}
	}
	confirmed, _ := json.Marshal(r.c.template()["spec"])
	givenBack = func(when string) {
		t.Helper()
		if now, _ := json.Marshal(r.c.template()["spec"]); string(now) != string(confirmed) || revision(r.c.template()) != "v2" {
			t.Fatalf("%s the template in force is of %q, not of the last one confirmed", when, revision(r.c.template()))
		}
	}
	r.c.silent = "v3"
	r.source = policy(t, "v3", "")
	stopped, stop := context.WithCancel(ctx)
	t.Cleanup(stop)
	r.c.stopOn, r.c.stop = "v3", stop
	if err := r.Sync(stopped); err == nil || stopped.Err() == nil || revision(r.c.template()) != "v3" {
		t.Fatalf("the loader was not stopped half way: %v, template of %q", err, revision(r.c.template()))
	}
	return r, anew, givenBack
}

// A loader started with a policy in force that nobody confirmed, and without the TSA, cannot ask what is active:
// it still puts the last confirmed policy back, which the cluster holds, and is not ready.
func TestANewLoaderWithoutTheTSAGivesBackTheLastConfirmedPolicy(t *testing.T) {
	ctx := context.Background()
	for name, gone := range map[string]func(*rig){
		"no answer":                  func(r *rig) { r.source = nil },
		"an answer without a policy": func(r *rig) { r.source = &tsabundle.Source{Coordinates: coords.At("v9"), Bundle: "x"} },
		"another policy's": func(r *rig) {
			other := *policy(t, "v3", "\n# v3\n")
			other.Name = "other"
			r.source = &other
		},
	} {
		t.Run(name, func(t *testing.T) {
			r, anew, givenBack := stoppedHalfWay(t)
			active := r.source
			gone(r)
			l := anew()
			if err := l.Sync(ctx); err == nil || !strings.Contains(err.Error(), "the TSA policy service") || l.Loaded() != "" {
				t.Fatalf("a new loader without the TSA: %v, loaded %q", err, l.Loaded())
			}
			givenBack("after a new loader without the TSA")
			// A change by hand is taken back all the same.
			r.c.byHand(constraintPath, object{"enforcementAction": "dryrun"})
			if err := l.Sync(ctx); err == nil || r.c.object(constraintPath)["spec"].(object)["enforcementAction"] != "deny" {
				t.Fatalf("a change by hand without the TSA: %v", err)
			}
			givenBack("at the next poll without the TSA")
			// The TSA back, and Gatekeeper reporting: the policy that was never confirmed is loaded.
			r.source, r.c.silent = active, ""
			if err := l.Sync(ctx); err != nil || l.Loaded() != "v3" || revision(r.c.template()) != "v3" {
				t.Fatalf("the TSA back: %v, loaded %q", err, l.Loaded())
			}
		})
	}
	// With no record of a confirmed policy on the cluster, or one that cannot be read, there is nothing to go back
	// to: nothing is written.
	for name, lose := range map[string]func(annotations object){
		"no record":             func(a object) { delete(a, ConfirmedAnnotation) },
		"a record cut off":      func(a object) { a[ConfirmedAnnotation] = a[ConfirmedAnnotation].(string)[:40] },
		"a record of no policy": func(a object) { a[ConfirmedAnnotation] = `{"Bundle":"registry/b@sha256:v2","Revision":"v2"}` },
	} {
		r, anew, _ := stoppedHalfWay(t)
		r.c.annotate(lose)
		r.source = nil
		writes := r.c.writes
		if err := anew().Sync(ctx); err == nil || r.c.writes != writes || revision(r.c.template()) != "v3" {
			t.Fatalf("%s: %v, %d writes", name, err, r.c.writes-writes)
		}
	}
}

// The last confirmed policy is put back before the TSA is asked anything: a TSA that takes its time to answer, or
// to fail, does not keep an unconfirmed policy in force meanwhile.
func TestANewLoaderGivesBackTheLastConfirmedPolicyBeforeItAsksTheTSA(t *testing.T) {
	ctx := context.Background()
	r, anew, givenBack := stoppedHalfWay(t)
	r.hang = make(chan struct{})
	answer := sync.OnceFunc(func() { close(r.hang) })
	t.Cleanup(answer)
	l, done, before := anew(), make(chan error, 1), r.asked.Load()
	go func() { done <- l.Sync(ctx) }()
	for end := time.Now().Add(5 * time.Second); r.asked.Load() == before; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the TSA was never asked")
		}
	}
	// The TSA has the request and has not answered it: v2 is back already.
	givenBack("while the TSA has not answered")
	select {
	case err := <-done:
		t.Fatalf("the loader did not wait for the TSA: %v", err)
	default:
	}
	// It answers at last, with the policy nobody confirmed, and Gatekeeper reports it now: it is loaded.
	r.c.silent = ""
	answer()
	if err := <-done; err != nil || l.Loaded() != "v3" {
		t.Fatalf("once the TSA answered: %v, loaded %q", err, l.Loaded())
	}

	// A TSA nobody can reach: the same, and the loader says why it loaded nothing.
	r, anew, givenBack = stoppedHalfWay(t)
	l = anew()
	l.Source = "http://127.0.0.1:1" + coords.SourcePath()
	if err := l.Sync(ctx); err == nil || !strings.Contains(err.Error(), "the TSA policy service did not answer") || l.Loaded() != "" {
		t.Fatalf("a TSA nobody can reach: %v, loaded %q", err, l.Loaded())
	}
	givenBack("with a TSA nobody can reach")
}

func TestANewLoaderGivesBackTheLastConfirmedPolicy(t *testing.T) {
	ctx := context.Background()
	r, anew, givenBack := stoppedHalfWay(t)
	// Not knowing what was confirmed, a loader writes nothing.
	l, writes := anew(), r.c.writes
	r.c.down = true
	if err := l.Sync(ctx); err == nil || r.c.writes != writes {
		t.Fatalf("without the API: %v, %d writes", err, r.c.writes-writes)
	}
	r.c.down = false
	if err := l.Sync(ctx); err == nil || !strings.Contains(err.Error(), "revision v3: not confirmed in force") || l.Loaded() != "" {
		t.Fatalf("a new loader on a policy never confirmed: %v, loaded %q", err, l.Loaded())
	}
	givenBack("after a new loader")
	// So it does when the TSA has a policy the loader itself can make no template of.
	for extra, reason := range map[string]string{"other := data.inventory": "data.bundle and data.config", "# " + strings.Repeat("x", 250<<10): "too large"} {
		r.c.byHand(templatePath, object{"targets": []any{}})
		r.source = policy(t, "v4", "\n"+extra+"\n")
		if err := anew().Sync(ctx); err == nil || !strings.Contains(err.Error(), reason) {
			t.Fatalf("a policy that is refused for %q: %v", reason, err)
		}
		givenBack("with a policy no template can be made of")
	}
	l = anew()
	r.source = policy(t, "v2", "")
	if err := l.Sync(ctx); err != nil || l.Loaded() != "v2" {
		t.Fatalf("a new loader on the confirmed policy: %v, loaded %q", err, l.Loaded())
	}
	givenBack("with the confirmed policy declared")
	// What the cluster says was confirmed is only what to go back to: the policy loaded is the TSA's.
	r.c.annotate(func(a object) {
		a[ConfirmedAnnotation] = strings.ReplaceAll(a[ConfirmedAnnotation].(string), "ADM-PRIVILEGED", "ADM-OTHER")
	})
	l = anew()
	if err := l.Sync(ctx); err != nil || l.Loaded() != "v2" {
		t.Fatalf("a new loader on an altered record: %v, loaded %q", err, l.Loaded())
	}
	givenBack("with an altered record")
	if s, _ := r.c.template()["metadata"].(object)["annotations"].(object)[ConfirmedAnnotation].(string); strings.Contains(s, "ADM-OTHER") || !strings.Contains(s, "ADM-PRIVILEGED") {
		t.Fatal("the altered record was kept")
	}
}

// The template carries the last confirmed policy in an annotation, and the API server takes only so much in
// them: a policy that does not fit is refused before anything is written, and the one in force stays.
func TestAPolicyTooLargeToKeepIsNotLoaded(t *testing.T) {
	ctx, r := context.Background(), newRig(t)
	large := func(revision string) *tsabundle.Source {
		return policy(t, revision, "\n# "+strings.Repeat("x", 250<<10)+"\n")
	}
	r.source = large("v1")
	if err := r.Sync(ctx); err == nil || !strings.Contains(err.Error(), "too large") || r.Loaded() != "" || r.c.writes != 0 {
		t.Fatalf("a large first policy: %v, loaded %q, %d writes", err, r.Loaded(), r.c.writes)
	}
	r.source = policy(t, "v2", "")
	if err := r.Sync(ctx); err != nil || r.Loaded() != "v2" {
		t.Fatalf("the next policy: %v, loaded %q", err, r.Loaded())
	}
	r.source = large("v3")
	r.c.byHand(constraintPath, object{"enforcementAction": "dryrun"})
	if err := r.Sync(ctx); err == nil || !strings.Contains(err.Error(), "too large") || r.Loaded() != "" || revision(r.c.template()) != "v2" {
		t.Fatalf("a large policy after it: %v, loaded %q, template of %q", err, r.Loaded(), revision(r.c.template()))
	}
	if got := r.c.object(constraintPath)["spec"].(object)["enforcementAction"]; got != "deny" {
		t.Fatalf("the constraint was left at %v", got)
	}
}

// No answer is not a refusal: the bundle is tried again at the next poll.
func TestLoaderTriesAgainWhatWasNotRefused(t *testing.T) {
	ctx := context.Background()
	for name, trouble := range map[string]func(*rig, bool){
		"an API that fails":       func(r *rig, on bool) { r.c.down = on },
		"a webhook pod missing":   func(r *rig, on bool) { r.c.pods = map[bool]int{true: 1, false: 2}[on] },
		"a Gatekeeper that waits": func(r *rig, on bool) { r.c.slow = on },
	} {
		for _, revisionNow := range []string{"v1", "v2"} { // the one in force, and a new one
			r := newRig(t)
			r.source = policy(t, "v1", "")
			if err := r.Sync(ctx); err != nil {
				t.Fatal(err)
			}
			r.source = policy(t, revisionNow, "")
			trouble(r, true)
			err := r.Sync(ctx)
			if revisionNow == "v2" && (err == nil || strings.Contains(err.Error(), "refused") || r.Loaded() != "" || revision(r.c.template()) != "v1") {
				t.Errorf("%s: %v, loaded %q, template of %q", name, err, r.Loaded(), revision(r.c.template()))
			}
			trouble(r, false)
			if err := r.Sync(ctx); err != nil || r.Loaded() != revisionNow {
				t.Errorf("%s, then well again: %v, loaded %q", name, err, r.Loaded())
			}
		}
	}
}

// While Gatekeeper has not answered on a new policy, the loader is not ready on the one before and goes
// on taking back what others change of it.
func TestLoaderKeepsThePolicyInForceWhileItTriesTheNext(t *testing.T) {
	ctx, r := context.Background(), newRig(t)
	r.source = policy(t, "v1", "")
	if err := r.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	constraint := r.c.object(constraintPath)["spec"]
	LoadWindow = 2 * time.Second
	r.c.mu.Lock()
	r.c.slow = true
	r.c.mu.Unlock()
	r.source = policy(t, "v2", "")
	done := make(chan error, 1)
	go func() { done <- r.Sync(ctx) }()
	until := func(what string, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(time.Second); !ok(); time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("not while the next policy is tried: %s", what)
			}
		}
	}
	until("the candidate is there", func() bool { return revision(r.c.object(templatePath+"candidate")) == "v2" })
	until("the loader is not ready", func() bool { return r.Loaded() == "" })
	r.c.byHand(constraintPath, object{"match": object{"excludedNamespaces": []any{"*"}}})
	until("the constraint is put back", func() bool { return reflect.DeepEqual(r.c.object(constraintPath)["spec"], constraint) })
	select {
	case err := <-done:
		t.Fatalf("the wait was already over: %v", err)
	default:
	}
	if err := <-done; err == nil || revision(r.c.template()) != "v1" {
		t.Fatalf("without an answer: %v, template of %q", err, revision(r.c.template()))
	}
}

// The kind of the constraint exists only a moment after its template, and the first load waits for it.
func TestLoaderWaitsForTheConstraintsKind(t *testing.T) {
	ctx, r := context.Background(), newRig(t)
	var log strings.Builder
	r.Log = slog.New(slog.NewTextHandler(&log, nil))
	r.c.noKind = 3
	r.source = policy(t, "v1", "")
	if err := r.Sync(ctx); err != nil || r.Loaded() != "v1" || !strings.Contains(log.String(), `previous_revision=""`) {
		t.Fatalf("%v, loaded %q, log: %s", err, r.Loaded(), log.String())
	}
}

func TestLoaderCountsTheWebhookPods(t *testing.T) {
	ctx, r := context.Background(), newRig(t)
	r.source = policy(t, "v1", "")
	r.c.pods = 1
	if err := r.Sync(ctx); err == nil || r.Loaded() != "" {
		t.Fatalf("one of two webhook pods: %v, loaded %q", err, r.Loaded())
	}
	r = newRig(t)
	r.source = policy(t, "v1", "")
	if err := r.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	// Reports of the generation before do not count for this one.
	r.c.slow = true
	r.source = policy(t, "v2", "")
	if err := r.Sync(ctx); err == nil || r.Loaded() != "" {
		t.Fatalf("a stale report counted: %v, loaded %q", err, r.Loaded())
	}
}

func TestLoaderRefusesAPolicyItCannotGive(t *testing.T) {
	ctx, r := context.Background(), newRig(t)
	for name, change := range map[string]func(*tsabundle.Source){
		"other data":       func(s *tsabundle.Source) { s.Rego += "\nx := data.inventory\n" },
		"no policy":        func(s *tsabundle.Source) { s.Rego = "" },
		"no bundle":        func(s *tsabundle.Source) { s.Bundle = "" },
		"a name with dots": func(s *tsabundle.Source) { s.Name = "a.b" },
		"a candidate's":    func(s *tsabundle.Source) { s.Name = "admissioncandidate" },
	} {
		r.source = policy(t, "v1", "")
		change(r.source)
		if err := r.Sync(ctx); err == nil || r.c.writes != 0 || r.Loaded() != "" {
			t.Errorf("%s: %v, %d writes", name, err, r.c.writes)
		}
	}
	r.source = policy(t, "v1", "")
	r.API.Token = func() (string, error) { return "other", nil }
	if err := r.Sync(ctx); err == nil || !strings.Contains(err.Error(), "401: Unauthorized") {
		t.Errorf("refused by the API: %v", err)
	}
}
