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

// cluster is the Kubernetes API with Gatekeeper behind it: an applied object is given a generation when
// its spec changed, and Gatekeeper's webhook pods report it after the next read, refusing a template
// whose Rego holds "refuse me".
type cluster struct {
	mu      sync.Mutex
	objects map[string]object
	writes  int
	pods    int
	slow    bool // Gatekeeper reports nothing new
}

func (c *cluster) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer token" {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"message":"Unauthorized"}`)
		return
	}
	constraint := strings.HasPrefix(r.URL.Path, "/apis/constraints.gatekeeper.sh/")
	if constraint && c.objects["/apis/templates.gatekeeper.sh/v1/constrainttemplates/tsafacisadmission"] == nil {
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"message":"404 page not found"}`)
		return
	}
	now := c.objects[r.URL.Path]
	if r.Method == http.MethodPatch {
		if r.URL.Query().Get("fieldManager") != "tsa-policy-loader" || r.URL.Query().Get("force") != "true" || r.Header.Get("Content-Type") != "application/apply-patch+yaml" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var o object
		_ = json.NewDecoder(r.Body).Decode(&o)
		meta := o["metadata"].(object)
		meta["uid"], meta["generation"] = "uid", 1.0
		if now != nil {
			meta["generation"] = now["metadata"].(object)["generation"]
			o["status"] = now["status"]
			if !reflect.DeepEqual(now["spec"], o["spec"]) {
				meta["generation"] = meta["generation"].(float64) + 1
			}
		}
		c.objects[r.URL.Path] = o
		c.writes++
		answer, _ := json.Marshal(o)
		if !c.slow {
			spec, _ := json.Marshal(o["spec"])
			pods := []any{}
			for range c.pods {
				pod := object{"observedGeneration": meta["generation"], "operations": []any{"webhook"}}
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
			o["status"] = object{"byPod": append(pods, object{"observedGeneration": meta["generation"], "operations": []any{"audit"}, "templateUID": "uid"})}
		}
		_, _ = w.Write(answer)
		return
	}
	if now == nil {
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"message":"not found"}`)
		return
	}
	_ = json.NewEncoder(w).Encode(now)
}

func (c *cluster) template() object {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.objects["/apis/templates.gatekeeper.sh/v1/constrainttemplates/tsafacisadmission"]
}

type rig struct {
	*Loader
	c      *cluster
	source *tsabundle.Source // what the TSA pod answers; nil: 503
}

func newRig(t *testing.T) *rig {
	t.Helper()
	LoadWindow, pause = 300*time.Millisecond, time.Millisecond
	r := &rig{c: &cluster{objects: map[string]object{}, pods: 2}}
	tsa := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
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
		Constraint: json.RawMessage(`{"enforcementAction":"deny"}`)}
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
	constraint := r.c.objects["/apis/constraints.gatekeeper.sh/v1beta1/tsafacisadmission/tsa-facis-admission"]
	if constraint["kind"] != "TsaFacisAdmission" || constraint["spec"].(object)["enforcementAction"] != "deny" {
		t.Fatalf("constraint: %v", constraint)
	}
	// The TSA gone: what is loaded stays, and is no longer reported as current.
	r.source = nil
	if err := r.Sync(ctx); err == nil || r.Loaded() != "" || revision(r.c.template()) != "v2" {
		t.Fatalf("without the TSA: %v, loaded %q, template of %q", err, r.Loaded(), revision(r.c.template()))
	}
	// A change made beside the loader is taken back.
	r.c.template()["spec"] = object{}
	r.source = policy(t, "v2", "")
	if err := r.Sync(ctx); err != nil || len(r.c.template()["spec"].(object)) == 0 {
		t.Fatalf("a changed template was left: %v", err)
	}
}

func TestLoaderRestoresThePolicyBeforeOneGatekeeperRefuses(t *testing.T) {
	ctx, r := context.Background(), newRig(t)
	r.source = policy(t, "v1", "")
	if err := r.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	good, _ := json.Marshal(r.c.template()["spec"])
	r.source = policy(t, "v2", "\n# refuse me\n")
	if err := r.Sync(ctx); err == nil || !strings.Contains(err.Error(), "refused by Gatekeeper: ingest_error rego_type_error") || r.Loaded() != "" {
		t.Fatalf("a refused policy: %v, loaded %q", err, r.Loaded())
	}
	if now, _ := json.Marshal(r.c.template()["spec"]); string(now) != string(good) || revision(r.c.template()) != "v1" {
		t.Fatalf("the template is of %q, not the one before", revision(r.c.template()))
	}
	// Left alone for a while, then tried again; another bundle is tried at once.
	writes := r.c.writes
	if err := r.Sync(ctx); err == nil || r.c.writes != writes {
		t.Fatalf("a refused bundle was tried again at once: %v", err)
	}
	r.source = policy(t, "v3", "")
	if err := r.Sync(ctx); err != nil || r.Loaded() != "v3" {
		t.Fatalf("the next bundle: %v, loaded %q", err, r.Loaded())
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
