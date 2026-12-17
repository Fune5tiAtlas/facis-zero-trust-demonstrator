package bdd

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/cucumber/godog"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/gatekeeperload"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/tsabundle"
)

// ZT-36 is decided from the record of scripts/verify-tsa-policy/admission.sh, which submits real
// workloads to a kind cluster where Gatekeeper enforces the policy the TSA policy service holds:
//
//	BDD_GATEKEEPER_TSA_RECORD  the --out directory of one run (docs/evidences/gatekeeper-tsa-policy-kind-…)
//
// A missing record fails the scenario and is named; in the cluster dry run every step is skipped.
type gatekeeperPolicyRecord struct {
	attempts []admissionAttempt
	// What the TSA served and what Gatekeeper was given, by revision.
	sources   map[string]tsabundle.Source
	templates map[string]gatekeeperObject
	// The constraint as the run left it.
	constraint gatekeeperObject
}

type gatekeeperObject struct {
	Kind     string
	Metadata struct {
		Name        string
		Annotations map[string]string
	}
	Spec json.RawMessage
}

// admissionAttempt is one line of attempts.jsonl: a workload submitted to the API server, what the
// server answered, and the TSA's decision on the same object (null when it was not there to ask).
type admissionAttempt struct {
	Stage, Case, Namespace string
	Admitted               *bool
	Message                string
	TSA                    *struct {
		Allow      *bool
		Revision   string `json:"bundle_revision"`
		Violations []string
	}
}

// admissionCases are the workloads and the reason each is refused for by a revision that covers it.
var admissionCases = map[string]string{"compliant": "", "privileged": "ADM-PRIVILEGED", "privileged-deployment": "ADM-PRIVILEGED",
	"host-network": "ADM-HOST-NAMESPACE", "host-path": "ADM-HOST-PATH", "may-run-as-root": "ADM-RUN-AS-ROOT"}

// expectedAttempt is what the run must have seen: the revision the TSA decided under, and the one
// Gatekeeper refused under, "" for a workload that was admitted.
type expectedAttempt struct{ stage, name, tsa, refusedBy string }

// admissionRun is the run, attempt by attempt. v1 leaves running as root to the zone; v2 does not.
var admissionRun = []expectedAttempt{
	// The control: without the policy the same workload is admitted, so nothing else refuses it.
	{"before", "privileged", "", ""},
	{"v1", "compliant", "v1", ""}, {"v1", "may-run-as-root", "v1", ""},
	{"v1", "privileged", "v1", "v1"}, {"v1", "host-network", "v1", "v1"}, {"v1", "host-path", "v1", "v1"}, {"v1", "privileged-deployment", "v1", "v1"},
	// In a namespace without the admission label Gatekeeper is not asked.
	{"v1", "privileged", "v1", ""},
	{"v2", "compliant", "v2", ""},
	{"v2", "may-run-as-root", "v2", "v2"}, {"v2", "privileged", "v2", "v2"}, {"v2", "host-network", "v2", "v2"}, {"v2", "host-path", "v2", "v2"}, {"v2", "privileged-deployment", "v2", "v2"},
	// A bundle of another key is loaded by neither; without the TSA, and with a bundle only the TSA
	// takes, Gatekeeper keeps enforcing v2.
	{"other-key", "may-run-as-root", "v2", "v2"},
	{"tsa-gone", "compliant", "", ""}, {"tsa-gone", "privileged", "", "v2"},
	{"refused-by-gatekeeper", "compliant", "v4", ""}, {"refused-by-gatekeeper", "privileged", "v4", "v2"},
	{"rollback", "may-run-as-root", "v1", ""}, {"rollback", "privileged", "v1", "v1"},
	{"by-hand", "privileged", "v1", "v1"},
}

// The index of the attempt in the namespace without the label, the one whose outcome is not the TSA's.
const unlabelledAttempt = 7

func readGatekeeperPolicyRecord(dir string) (*gatekeeperPolicyRecord, error) {
	if dir == "" {
		return nil, errors.New("BDD_GATEKEEPER_TSA_RECORD names no record of scripts/verify-tsa-policy/admission.sh")
	}
	if err := passedRun(dir, "verify-tsa-admission"); err != nil {
		return nil, err
	}
	r := &gatekeeperPolicyRecord{sources: map[string]tsabundle.Source{}, templates: map[string]gatekeeperObject{}}
	read := func(name string, v any) error {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err == nil {
			err = json.Unmarshal(raw, v)
		}
		if err != nil {
			return fmt.Errorf("%s/%s: %w", dir, name, err)
		}
		return nil
	}
	for _, revision := range []string{"v1", "v2"} {
		var s tsabundle.Source
		var t gatekeeperObject
		if err := errors.Join(read("source-"+revision+".json", &s), read("template-"+revision+".json", &t)); err != nil {
			return nil, err
		}
		r.sources[revision], r.templates[revision] = s, t
	}
	if err := read("constraint.json", &r.constraint); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(filepath.Join(dir, "attempts.jsonl"))
	if err != nil {
		return nil, err
	}
	lines := bufio.NewScanner(bytes.NewReader(raw))
	lines.Buffer(nil, 1<<20)
	for lines.Scan() {
		var a admissionAttempt
		if err := json.Unmarshal(lines.Bytes(), &a); err != nil {
			return nil, fmt.Errorf("%s/attempts.jsonl: %w", dir, err)
		}
		r.attempts = append(r.attempts, a)
	}
	return r, lines.Err()
}

var bundleReference = regexp.MustCompile(`^[^@/]+/[^@]+@sha256:[0-9a-f]{64}$`)

// loadedThroughTheTSA: under each revision the template on the cluster is the one the loader makes of
// the policy the TSA served, and names the signed bundle it came from; the two are different policies.
func (r *gatekeeperPolicyRecord) loadedThroughTheTSA() error {
	for revision, s := range r.sources {
		want, err := gatekeeperload.Template(s)
		if err != nil {
			return fmt.Errorf("%s: %w", revision, err)
		}
		var w gatekeeperObject
		raw, _ := json.Marshal(want)
		if err := json.Unmarshal(raw, &w); err != nil {
			return err
		}
		got := r.templates[revision]
		if s.Version != revision || !bundleReference.MatchString(s.Bundle) {
			return fmt.Errorf("%s: the TSA served revision %q of %q", revision, s.Version, s.Bundle)
		}
		if got.Kind != w.Kind || got.Metadata.Name != w.Metadata.Name || !sameJSON(withoutDefaults(got.Spec), w.Spec) {
			return fmt.Errorf("%s: the template Gatekeeper was given is not the policy the TSA served", revision)
		}
		for k, v := range w.Metadata.Annotations {
			if got.Metadata.Annotations[k] != v {
				return fmt.Errorf("%s: the template's %s is %q, not %q", revision, k, got.Metadata.Annotations[k], v)
			}
		}
	}
	if a, b := r.sources["v1"], r.sources["v2"]; a.Bundle == b.Bundle || sameJSON(a.Data, b.Data) {
		return errors.New("the two revisions are one policy")
	}
	var spec struct{ EnforcementAction string }
	if json.Unmarshal(r.constraint.Spec, &spec) != nil || spec.EnforcementAction != "deny" || r.constraint.Kind != "TsaFacisAdmission" {
		return fmt.Errorf("the constraint %s does not deny", r.constraint.Kind)
	}
	return nil
}

// withoutDefaults is a template's spec without the one value the API server adds to it, a constraint
// schema left empty. A schema that says anything stays, and then the spec is not the loader's.
func withoutDefaults(spec json.RawMessage) json.RawMessage {
	var s map[string]any
	if json.Unmarshal(spec, &s) != nil {
		return spec
	}
	crd, _ := s["crd"].(map[string]any)
	inner, _ := crd["spec"].(map[string]any)
	if !reflect.DeepEqual(inner["validation"], map[string]any{"legacySchema": false}) {
		return spec
	}
	delete(inner, "validation")
	raw, _ := json.Marshal(s)
	return raw
}

func sameJSON(a, b json.RawMessage) bool {
	var x, y any
	return json.Unmarshal(a, &x) == nil && json.Unmarshal(b, &y) == nil && reflect.DeepEqual(x, y)
}

// enforced: the run's attempts, all of them and in their order, each with the outcome its revision
// gives: a violating workload was denied by Gatekeeper, in the policy's words and for the TSA's own
// reasons, and every other was admitted.
func (r *gatekeeperPolicyRecord) enforced() error {
	if len(r.attempts) != len(admissionRun) {
		return fmt.Errorf("the record holds %d attempts, not %d", len(r.attempts), len(admissionRun))
	}
	for i, want := range admissionRun {
		a, what := r.attempts[i], fmt.Sprintf("attempt %d (%s, %s)", i+1, want.stage, want.name)
		if a.Stage != want.stage || a.Case != want.name || (a.Namespace == "unlabelled") != (i == unlabelledAttempt) {
			return fmt.Errorf("%s: the record holds %s, %s in %s", what, a.Stage, a.Case, a.Namespace)
		}
		if a.Admitted == nil || *a.Admitted != (want.refusedBy == "") {
			return fmt.Errorf("%s: not the outcome of that revision: %s", what, a.Message)
		}
		if want.refusedBy != "" {
			if err := a.deniedBy(want.refusedBy, admissionCases[want.name]); err != nil {
				return fmt.Errorf("%s: %w", what, err)
			}
		}
		if err := a.decidedByTheTSA(want, i == unlabelledAttempt); err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
	}
	return nil
}

func suffix(revision string) string { return " (policy facis/admission, revision " + revision + ")" }

// deniedBy: Gatekeeper's webhook denied it, by this policy's constraint and no other, for the one reason.
func (a admissionAttempt) deniedBy(revision, reason string) error {
	_, said, ok := strings.Cut(a.Message, `admission webhook "validation.gatekeeper.sh" denied the request: `)
	said = strings.TrimSpace(said)
	if !ok || !strings.HasPrefix(said, "[tsa-facis-admission] "+reason+": ") || !strings.HasSuffix(said, suffix(revision)) || strings.Contains(said, "\n") {
		return fmt.Errorf("not denied by the policy of %s for %s: %s", revision, reason, a.Message)
	}
	return nil
}

// decidedByTheTSA: the TSA, asked about the same object, decided as Gatekeeper did and for the same
// reason, each naming its own revision.
func (a admissionAttempt) decidedByTheTSA(want expectedAttempt, unlabelled bool) error {
	if want.tsa == "" {
		if a.TSA != nil {
			return errors.New("the TSA was not there to decide")
		}
		return nil
	}
	if a.TSA == nil || a.TSA.Allow == nil || a.TSA.Revision != want.tsa {
		return fmt.Errorf("no decision of the TSA under %s", want.tsa)
	}
	if *a.TSA.Allow != (len(a.TSA.Violations) == 0) || (!unlabelled && *a.TSA.Allow != *a.Admitted) {
		return fmt.Errorf("the TSA decided %t with %q", *a.TSA.Allow, a.TSA.Violations)
	}
	if want.refusedBy != "" && (len(a.TSA.Violations) != 1 ||
		!strings.Contains(a.Message, strings.TrimSuffix(a.TSA.Violations[0], suffix(want.tsa))+suffix(want.refusedBy))) {
		return fmt.Errorf("the TSA's reason is %q, Gatekeeper's %s", a.TSA.Violations, a.Message)
	}
	return nil
}

type gatekeeperPolicyRow struct {
	dryRun bool
	record *gatekeeperPolicyRecord
}

func registerGatekeeperPolicyRow(ctx *godog.ScenarioContext, dryRun bool) {
	g := &gatekeeperPolicyRow{dryRun: dryRun}
	step := func(text string, run func() error) {
		ctx.Step(exact(text), func() error {
			if g.dryRun {
				return godog.ErrSkip
			}
			return run()
		})
	}
	step("OPA Gatekeeper deployed together with the XFSC TSA Policy Service and a published Rego policy package", func() (err error) {
		g.record, err = readGatekeeperPolicyRecord(recordDir("BDD_GATEKEEPER_TSA_RECORD"))
		return err
	})
	step("a workload subject to that policy is submitted for admission", func() error {
		if !slices.ContainsFunc(g.record.attempts, func(a admissionAttempt) bool { return a.Stage == "v1" }) {
			return errors.New("the record holds no workload submitted under the loaded policy")
		}
		return nil
	})
	step("Gatekeeper loads the policy through the TSA Policy Service and enforces the decision AND a workload violating the policy is denied at admission.", func() error {
		return errors.Join(g.record.loadedThroughTheTSA(), g.record.enforced())
	})
}
