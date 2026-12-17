package bdd

import (
	"encoding/json"
	"strings"
	"testing"
)

const gatekeeperPolicyRecordDir = "docs/evidences/gatekeeper-tsa-policy-kind-2026-12-17"

func decideGatekeeperPolicy(dir string) error {
	r, err := readGatekeeperPolicyRecord(dir)
	if err != nil {
		return err
	}
	if err := r.loadedThroughTheTSA(); err != nil {
		return err
	}
	return r.enforced()
}

// The committed record is accepted, and refused with any one fact the row rests on changed, the refusal
// naming what is wrong.
func TestGatekeeperPolicyRecordDecider(t *testing.T) {
	if err := decideGatekeeperPolicy(repoPath(gatekeeperPolicyRecordDir)); err != nil {
		t.Fatal(err)
	}
	read := func() *gatekeeperPolicyRecord {
		r, err := readGatekeeperPolicyRecord(repoPath(gatekeeperPolicyRecordDir))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	for i, want := range admissionRun {
		changes := map[string]func(*admissionAttempt){
			"with the other outcome": func(a *admissionAttempt) { *a.Admitted = !*a.Admitted },
			"without an outcome":     func(a *admissionAttempt) { a.Admitted = nil },
			"of another stage":       func(a *admissionAttempt) { a.Stage = "other" },
			"of another workload":    func(a *admissionAttempt) { a.Case = "other" },
			"in another namespace": func(a *admissionAttempt) {
				a.Namespace = map[bool]string{true: "admission-proof", false: "unlabelled"}[a.Namespace == "unlabelled"]
			},
		}
		if want.tsa != "" {
			changes["without the TSA's decision"] = func(a *admissionAttempt) { a.TSA = nil }
			changes["decided under another revision"] = func(a *admissionAttempt) { a.TSA.Revision = "v9" }
			changes["with the TSA deciding otherwise"] = func(a *admissionAttempt) { *a.TSA.Allow = !*a.TSA.Allow }
		}
		if want.refusedBy != "" {
			changes["refused under another revision"] = func(a *admissionAttempt) {
				a.Message = strings.ReplaceAll(a.Message, "revision "+want.refusedBy, "revision v9")
			}
			changes["refused by another constraint"] = func(a *admissionAttempt) {
				a.Message = strings.ReplaceAll(a.Message, "[tsa-facis-admission]", "[ztd-image-digest]")
			}
			changes["refused by something else"] = func(a *admissionAttempt) { a.Message = "pods is forbidden: exceeded quota" }
			changes["refused for another reason"] = func(a *admissionAttempt) {
				a.Message = strings.ReplaceAll(a.Message, admissionCases[want.name], "ADM-KIND")
			}
			changes["refused for two reasons"] = func(a *admissionAttempt) { a.Message += "\n[tsa-facis-admission] another" + suffix(want.refusedBy) }
			if want.tsa != "" {
				changes["refused by the TSA for another reason"] = func(a *admissionAttempt) { a.TSA.Violations[0] = "ADM-KIND: other" + suffix(want.tsa) }
			}
		}
		for what, do := range changes {
			r := read()
			do(&r.attempts[i])
			if r.enforced() == nil {
				t.Errorf("accepted attempt %d (%s, %s) %s", i+1, want.stage, want.name, what)
			}
		}
		r := read()
		r.attempts = append(r.attempts[:i], r.attempts[i+1:]...)
		if r.enforced() == nil {
			t.Errorf("accepted without attempt %d (%s, %s)", i+1, want.stage, want.name)
		}
	}
	for what, do := range map[string]func(*gatekeeperPolicyRecord){
		"another policy on the cluster": func(r *gatekeeperPolicyRecord) {
			x := r.templates["v1"]
			x.Spec = json.RawMessage(strings.ReplaceAll(string(x.Spec), "ADM-PRIVILEGED", "ADM-OTHER"))
			r.templates["v1"] = x
		},
		"another policy in the TSA": func(r *gatekeeperPolicyRecord) {
			s := r.sources["v2"]
			s.Rego += "\n# changed"
			r.sources["v2"] = s
		},
		"other data in the TSA": func(r *gatekeeperPolicyRecord) {
			s := r.sources["v2"]
			s.Data = json.RawMessage(`{"bundle":{"revision":"v2"},"config":{}}`)
			r.sources["v2"] = s
		},
		"a template of another bundle": func(r *gatekeeperPolicyRecord) {
			r.templates["v1"].Metadata.Annotations["ztd.facis.io/tsa-bundle"] = r.sources["v2"].Bundle
		},
		"a template of another revision": func(r *gatekeeperPolicyRecord) {
			r.templates["v1"].Metadata.Annotations["ztd.facis.io/tsa-revision"] = "v2"
		},
		"a bundle without a digest": func(r *gatekeeperPolicyRecord) {
			s, x := r.sources["v1"], r.templates["v1"]
			s.Bundle = "registry/bundles:v1"
			x.Metadata.Annotations["ztd.facis.io/tsa-bundle"] = s.Bundle
			r.sources["v1"] = s
		},
		"one policy for both": func(r *gatekeeperPolicyRecord) {
			r.sources["v2"], r.templates["v2"] = r.sources["v1"], r.templates["v1"]
		},
		"a constraint that only warns": func(r *gatekeeperPolicyRecord) {
			r.constraint.Spec = json.RawMessage(strings.Replace(string(r.constraint.Spec), `"deny"`, `"warn"`, 1))
		},
	} {
		r := read()
		do(r)
		if r.loadedThroughTheTSA() == nil {
			t.Errorf("accepted %s", what)
		}
	}
	for name, m := range map[string][3]string{
		"a failed check":  {"verdict.txt", "PASS  v1, privileged:", "FAIL  v1, privileged:"},
		"a dirty tree":    {"environment.json", `"dirty": false`, `"dirty": true`},
		"another proof":   {"environment.json", `"verify-tsa-admission"`, `"verify-tsa-policy"`},
		"a failure":       {"environment.json", `"failures": 0`, `"failures": 1`},
		"a broken line":   {"attempts.jsonl", `{"stage":"v2"`, `{"stage":"v2`},
		"a broken source": {"source-v1.json", `"rego"`, `"code"`},
	} {
		if decideGatekeeperPolicy(mutated(t, gatekeeperPolicyRecordDir, m[0], m[1], m[2])) == nil {
			t.Errorf("accepted a record with %s", name)
		}
	}
	if _, err := readGatekeeperPolicyRecord(""); err == nil || !strings.Contains(err.Error(), "BDD_GATEKEEPER_TSA_RECORD") {
		t.Errorf("no record: %v", err)
	}
}
