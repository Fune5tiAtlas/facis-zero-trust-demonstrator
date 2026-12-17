package bdd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/cucumber/godog"
)

// The deciders of the attested-channel rows accept the committed two-zone records and refuse each
// one with the fact a row rests on taken out.
const (
	gatewayRecordDir = "docs/evidences/attestation-provisioning-kind-2026-11-30"
	tamperRecordDir  = "docs/evidences/atls-train-tamper-kind-2026-12-04"
	// verdictRecordDir is the first tamper record with zone B's side of the refused handshakes
	// (ZT-68), its two-zone proof in gateway/.
	verdictRecordDir = "docs/evidences/atls-verdict-on-wire-kind-2026-12-03"
	// reportRecordDir is the two-zone run on kind ZT-31 is decided from.
	reportRecordDir = "docs/evidences/atls-gateway-kind-2026-12-17"
)

// mutated copies a record (a repository path, or an absolute one) to a temporary directory and
// replaces every old with new in one file.
func mutated(t *testing.T, src, file, old, new string) string {
	t.Helper()
	dir := t.TempDir()
	if !filepath.IsAbs(src) {
		src = repoPath(src)
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if e.Name() == file {
			if !strings.Contains(string(raw), old) {
				t.Fatalf("%s holds no %q", file, old)
			}
			raw = []byte(strings.ReplaceAll(string(raw), old, new))
		}
		if err := os.WriteFile(filepath.Join(dir, e.Name()), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func gatewayDecides(dir string) error {
	r, err := readGatewayRecord(dir)
	if err != nil {
		return err
	}
	for _, check := range []func() error{r.started, r.channels, r.refusals} {
		if err := check(); err != nil {
			return err
		}
	}
	return nil
}

func tamperDecides(dir string) error {
	r, err := readTamperRecord(dir)
	if err != nil {
		return err
	}
	if err := r.carried(); err != nil {
		return err
	}
	return r.refused()
}

func TestGatewayRecordDecider(t *testing.T) {
	for _, dir := range []string{gatewayRecordDir, "docs/evidences/atls-gateway-kind-2026-11-25", verdictRecordDir + "/gateway", reportRecordDir} {
		if err := gatewayDecides(repoPath(dir)); err != nil {
			t.Fatalf("%s: %v", dir, err)
		}
	}
	for name, m := range map[string][3]string{
		"a failed check":            {"verdict.txt", "PASS  zone A: with its attester back", "FAIL  zone A: with its attester back"},
		"a dirty tree":              {"environment.json", `"dirty": false`, `"dirty": true`},
		"no verified start":         {"decisions-b-egress.jsonl", `"reason":"evidence_verified"`, `"reason":"evidence_unverified"`},
		"the ends' bindings differ": {"decisions-b-ingress.jsonl", `"binding":"`, `"binding":"0`},
		"TLS 1.2":                   {"decisions-a-egress.jsonl", `"tlsVersion":772}`, `"tlsVersion":771}`},
		"no answer":                 {"calls.txt", "zone b -> zone a: 200 from-zone-b", "zone b -> zone a: 000"},
		"the stranger answered":     {"calls.txt", "status=000pod ztd-stranger", "status=200pod ztd-stranger"},
		"no stranger refusal":       {"decisions-b-ingress.jsonl", "peer certificate identity rejected", "peer accepted"},
		"no attester refusal":       {"decisions-a-egress.jsonl", "local attester unavailable", "local attester ready"},
		"no tampered start refused": {"tampered-ingress-a.log", `"reason":"evidence_rejected"`, `"reason":"evidence_verified"`},
	} {
		if err := gatewayDecides(mutated(t, gatewayRecordDir, m[0], m[1], m[2])); err == nil {
			t.Errorf("accepted a record with %s", name)
		}
	}
	if err := gatewayDecides(""); err == nil {
		t.Error("accepted no record")
	}
}

func TestTamperRecordDecider(t *testing.T) {
	if err := tamperDecides(repoPath(tamperRecordDir)); err != nil {
		t.Fatal(err)
	}
	for name, m := range map[string][3]string{
		"another proof":             {"environment.json", `"verify-atls-gateway/train-tamper"`, `"verify-atls-gateway"`},
		"the tampered call carried": {"echo-b.log", "restored-5be28bee7c89", "tampered-5be28bee7c89"},
		"an answered tampered call": {"calls.txt", "tampered value published: 000", "tampered value published: 200 x"},
		"no measurement refusal":    {"refused-tampered.json", "CHAN-MEASUREMENT-MISMATCH", "CHAN-TRUST-UNREACHABLE"},
		"no ingress refusal":        {"refused-tampered-ingress.json", `"decision":"refused"`, `"decision":"established"`},
		"an unlogged accepted call": {"echo-b.log", "accepted-24432a5d83d4", "accepted-000000000000"},
		"no TRAIN on the channel":   {"established-restored.json", `,"train":{`, `,"untrained":{`},
	} {
		if err := tamperDecides(mutated(t, tamperRecordDir, m[0], m[1], m[2])); err == nil {
			t.Errorf("accepted a record with %s", name)
		}
	}
}

// ZT-68: the record is accepted only where both of zone B's roles were refused as not attested,
// with no channel. The record from before the verdict was sent on the wire holds no such refusal.
func TestToldRecordDecider(t *testing.T) {
	told := func(dir string) error {
		r, err := readTamperRecord(dir)
		if err != nil {
			return err
		}
		return r.told()
	}
	if err := tamperDecides(repoPath(verdictRecordDir)); err != nil {
		t.Fatal(err)
	}
	if err := told(repoPath(verdictRecordDir)); err != nil {
		t.Fatal(err)
	}
	if err := told(repoPath(tamperRecordDir)); err == nil {
		t.Error("accepted the record from before the verdict was sent on the wire")
	}
	for name, m := range map[string][3]string{
		"zone B's ingress established":      {"refused-tampered-b-ingress.json", `"decision":"refused"`, `"decision":"established"`},
		"zone B's egress refused otherwise": {"refused-tampered-b-egress.json", "atls: peer not attested", "atls: peer left before the attestation exchange completed"},
		"zone B's channel not checked":      {"verdict.txt", "PASS  tamper: zone B's egress", "PASS  tamper: zone b's egress"},
	} {
		if err := told(mutated(t, verdictRecordDir, m[0], m[1], m[2])); err == nil {
			t.Errorf("accepted a record with %s", name)
		}
	}
}

func reportDecides(dir string) error {
	r, err := readGatewayRecord(dir)
	if err != nil {
		return err
	}
	return r.reportChannels()
}

// ZT-31: the decider accepts the committed two-zone run on kind and refuses a copy with any one fact
// the row rests on changed, naming the fact.
func TestReportFormatDecider(t *testing.T) {
	if err := reportDecides(repoPath(reportRecordDir)); err != nil {
		t.Fatalf("%s: %v", reportRecordDir, err)
	}
	const first = "e5424755084b72d9422a44b3af0e4c11fe9564ce0334f0b591aef7c155303c18" // the first channel A -> B
	for name, m := range map[string][4]string{
		"a dirty tree":                 {"environment.json", `"dirty": false`, `"dirty": true`, "not a clean passed run"},
		"a FAIL line in the verdict":   {"verdict.txt", "PASS  zone A: with its attester back", "FAIL  zone A: with its attester back", "FAIL  zone A"},
		"another proof":                {"environment.json", `"verify-atls-gateway"`, `"attested-channel-zones"`, "not a clean passed run"},
		"no TRAIN entry at an end":     {"decisions-b-ingress.jsonl", `,"train":{`, `,"untrained":{`, "no TRAIN entry"},
		"an empty TRAIN entry":         {"decisions-a-egress.jsonl", `"entryUUID":"4989e45c-b9d1-56bd-8794-1a77faaba939"`, `"entryUUID":""`, "no TRAIN entry"},
		"TLS 1.2 at an end":            {"decisions-a-egress.jsonl", `"tlsVersion":772`, `"tlsVersion":771`, "not TLS 1.3"},
		"the wrong peer at an end":     {"decisions-a-egress.jsonl", `"peer":"spiffe://zone-b/gateway"`, `"peer":"spiffe://zone-c/gateway"`, "not spiffe://zone-b/gateway"},
		"another reason at an end":     {"decisions-b-egress.jsonl", `"reason":"mutual_attestation"`, `"reason":"server_attestation"`, "not mutual_attestation"},
		"no channel at zone B's entry": {"decisions-b-ingress.jsonl", `"decision":"established"`, `"decision":"refused"`, "no established decision"},
	} {
		err := reportDecides(mutated(t, reportRecordDir, m[0], m[1], m[2]))
		if err == nil {
			t.Errorf("accepted the record with %s", name)
		} else if !strings.Contains(err.Error(), m[3]) {
			t.Errorf("%s: the refusal does not name %q: %v", name, m[3], err)
		}
	}
	// Every binding at zone B's ingress changed, still 32 bytes: the two ends share none.
	// An unchanged copy (the replace is a no-op); the bindings are rewritten below.
	differ := mutated(t, reportRecordDir, "verdict.txt", "verdict", "verdict")
	path := filepath.Join(differ, "decisions-b-ingress.jsonl")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	flipped := regexp.MustCompile(`"binding":"[0-9a-f]`).ReplaceAllStringFunc(string(raw), func(m string) string {
		return m[:len(m)-1] + map[bool]string{true: "1", false: "0"}[m[len(m)-1] == '0']
	})
	if err := os.WriteFile(path, []byte(flipped), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reportDecides(differ); err == nil {
		t.Error("accepted the record with the bindings differing")
	} else if !strings.Contains(err.Error(), "the binding differs") {
		t.Errorf("the bindings differing: the refusal does not name the binding: %v", err)
	}
	// One channel A -> B with the binding cut to 16 bytes at both ends, the other channels at zone B's
	// ingress changed so that this is the only one left: only the length check refuses it.
	short := mutated(t, mutated(t, reportRecordDir, "decisions-a-egress.jsonl", first, first[:32]), "decisions-b-ingress.jsonl", first, first[:32])
	for _, f := range []string{"decisions-a-egress.jsonl", "decisions-b-ingress.jsonl"} {
		raw, err := os.ReadFile(filepath.Join(short, f))
		if err != nil {
			t.Fatal(err)
		}
		var kept []string
		for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
			if !strings.Contains(line, `"established"`) || strings.Contains(line, `"binding":"`+first[:32]+`"`) {
				kept = append(kept, line)
			}
		}
		if err := os.WriteFile(filepath.Join(short, f), []byte(strings.Join(kept, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := reportDecides(short); err == nil {
		t.Error("accepted a 16-byte binding at both ends")
	} else if !strings.Contains(err.Error(), "not 32 bytes") {
		t.Errorf("a 16-byte binding at both ends: the refusal does not name the length: %v", err)
	}
	if err := reportDecides(""); err == nil || !strings.Contains(err.Error(), "BDD_ATLS_GATEWAY_RECORD") {
		t.Errorf("no record: %v", err)
	}
}

// ZT-31: the row's three steps, called in order outside godog with the committed record named,
// decide passed and name the record, its being local and the tests' logs; without a record the first
// step fails naming the variable; in the cluster dry run every step is skipped. The second step runs
// the wire tests. The decision is written under a target of its own and removed afterwards: a unit
// test's decision is not the row's evidence, and bundles/bdd is uploaded by the release workflow.
func TestReportFormatSteps(t *testing.T) {
	t.Setenv("BDD_ATLS_GATEWAY_RECORD", reportRecordDir)
	t.Setenv("BDD_TARGET", "unit-test-not-evidence")
	t.Setenv("BDD_RUN_ID", "TestReportFormatSteps")
	// On a failure the run's decision and failing test lines are quoted before the steps below reset
	// the evidence directory, or here when a step stopped the test first.
	quoted := false
	quote := func() {
		if t.Failed() && !quoted {
			quoted = true
			quoteFailingLines(t, repoPath("bundles/bdd/evidence/bdd-zt-031/unit-test-not-evidence"))
		}
	}
	t.Cleanup(func() {
		quote()
		_ = os.RemoveAll(repoPath("bundles/bdd/evidence/bdd-zt-031/unit-test-not-evidence"))
		_ = os.Remove(repoPath("bundles/bdd/evidence/bdd-zt-031")) // only when nothing else is in it
	})
	c := &channelRows{}
	if err := c.reportFormatSetUp(); err != nil {
		t.Fatal(err)
	}
	if err := c.reportFormatTests(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := c.reportFormatDecide(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(c.evidence, "decision.txt"))
	if err != nil {
		t.Fatal(err)
	}
	decision := string(raw)
	for _, want := range []string{"bdd-zt-031 passed\n", "gateway record: " + repoPath(reportRecordDir) + "\n", localRecord + "\n",
		"test logs: " + filepath.Join(c.evidence, "internal_atls.jsonl")} {
		if !strings.Contains(decision, want) {
			t.Errorf("decision.txt holds no %q:\n%s", want, decision)
		}
	}

	quote()
	t.Setenv("BDD_ATLS_GATEWAY_RECORD", "")
	if err := (&channelRows{}).reportFormatSetUp(); err == nil || !strings.Contains(err.Error(), "BDD_ATLS_GATEWAY_RECORD") {
		t.Errorf("without a record the first step returned %v", err)
	}

	dry := &channelRows{servicesProof: servicesProof{dryRun: true}}
	for name, step := range map[string]func() error{
		"set up": dry.reportFormatSetUp,
		"tests":  func() error { return dry.reportFormatTests(context.Background()) },
		"decide": dry.reportFormatDecide,
	} {
		if err := step(); !errors.Is(err, godog.ErrSkip) {
			t.Errorf("dry run, %s: %v, not skipped", name, err)
		}
	}
}

// stepPatterns collects the step patterns a row registers.
type stepPatterns []string

func (s *stepPatterns) Step(expr, _ interface{}) { *s = append(*s, fmt.Sprint(expr)) }

// ZT-31: the row's steps are registered exactly when the generated pending list lacks its clauses:
// not while the row is pending, and with no other edit once it is marked implemented and the files
// are regenerated. The clauses are the feature file's.
func TestReportFormatRowBoundOnceImplemented(t *testing.T) {
	feature, err := os.ReadFile(repoPath("features/go/attested-channel.feature"))
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []string{"Given " + zt31Given, "When " + zt31When, "Then " + zt31Then} {
		if !strings.Contains(string(feature), "    "+step+"\n") {
			t.Fatalf("features/go/attested-channel.feature holds no step %q", step)
		}
	}
	clauses := []string{exact(zt31Given), exact(zt31When), exact(zt31Then)}
	without := slices.DeleteFunc(slices.Clone(pendingSteps), func(p string) bool { return slices.Contains(clauses, p) })
	with := append(slices.Clone(without), clauses...)
	for name, list := range map[string][]string{"the generated list": pendingSteps, "a list holding the clauses": with, "a list lacking them": without} {
		var got stepPatterns
		registerReportFormatRow(&got, &channelRows{}, list)
		want := clauses
		if slices.Contains(list, exact(zt31Given)) {
			want = nil
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: registered %v, want %v", name, got, want)
		}
	}
}

// quoteFailingLines logs, before the evidence directory dir is removed, the lines of its decision and
// of its tests' -json logs that tell why a run failed: the decision, and every test output line that
// names a failure or a test file's line.
func quoteFailingLines(t *testing.T, dir string) {
	t.Helper()
	logs, _ := filepath.Glob(filepath.Join(dir, "*", "*.jsonl"))
	decisions, _ := filepath.Glob(filepath.Join(dir, "*", "decision.txt"))
	for _, path := range append(decisions, logs...) {
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(raw), "\n") {
			var event struct{ Output string }
			if json.Unmarshal([]byte(line), &event) == nil && event.Output != "" {
				line = strings.TrimRight(event.Output, "\n")
			}
			if strings.HasSuffix(path, "decision.txt") || strings.Contains(line, "FAIL") || strings.Contains(line, "_test.go:") {
				t.Logf("%s: %s", filepath.Base(path), line)
			}
		}
	}
}
