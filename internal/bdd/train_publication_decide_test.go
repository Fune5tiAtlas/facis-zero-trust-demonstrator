package bdd

import (
	"slices"
	"strings"
	"testing"
)

// ZT-35's two records: the deployment that waits for TRAIN, and the two-zone run whose gateways resolve
// the peer's measurement from TRAIN.
const (
	publicationRecordDir = "docs/evidences/atls-train-publication-kind-2026-12-17"
	resolvedRecordDir    = "docs/evidences/atls-gateway-kind-2026-12-08"
)

func readPublication(t *testing.T) []publicationAttempt {
	t.Helper()
	r, err := readPublicationRecord(repoPath(publicationRecordDir))
	if err != nil {
		t.Fatal(err)
	}
	return r.attempts
}

// The deployment half: the committed record is accepted, and refused with any one fact the row rests
// on changed, the refusal naming what is wrong.
func TestPublicationRecordDecider(t *testing.T) {
	committed, err := readPublicationRecord(repoPath(publicationRecordDir))
	if err != nil {
		t.Fatal(err)
	}
	if err := committed.publishedBeforeDeployed(); err != nil {
		t.Fatal(err)
	}
	at := func(attempts []publicationAttempt, form, stage, name string) int {
		i := slices.IndexFunc(attempts, func(a publicationAttempt) bool { return a.Form == form && a.Stage == stage && a.Case == name })
		if i < 0 {
			t.Fatalf("the record holds no %s, %s, %s", form, stage, name)
		}
		return i
	}
	// refused: the record with the change is refused, and for that.
	refused := func(what, say string, change func([]publicationAttempt) []publicationAttempt) {
		t.Helper()
		r := &publicationRecord{change(readPublication(t)), committed.versions}
		if err := r.publishedBeforeDeployed(); err == nil || !strings.Contains(err.Error(), say) {
			t.Errorf("%s: %v, want a refusal with %q", what, err, say)
		}
	}
	zeros := strings.Repeat("0", 64)
	newPod := gatewayPod{Role: "cmcd", UID: "new", Ready: true}
	type change struct {
		at, name, say string
		do            func(*publicationAttempt)
	}
	changes := []change{
		{"read-diverges", "a refusal that left a new revision", "as they were", func(a *publicationAttempt) { *a.Release.After++ }},
		{"read-diverges", "a refusal that left a new pod", "as they were", func(a *publicationAttempt) { a.Pods.After = append(slices.Clone(a.Pods.After), newPod) }},
		{"read-diverges", "a refusal that left a new attester", "attester", func(a *publicationAttempt) { a.Attester.After = append(slices.Clone(a.Attester.After), newPod) }},
		{"read-diverges", "a refusal that left new material", "material as they were", func(a *publicationAttempt) {
			a.Material.After = append(slices.Clone(a.Material.After), materialObject{"cmcd-material", "new"})
		}},
		{"read-diverges", "a refusal from other pods than the attempt before it left", "does not start from", func(a *publicationAttempt) {
			a.Attester.Before = append(slices.Clone(a.Attester.Before), newPod)
			a.Attester.After = a.Attester.Before
		}},
		{"read-diverges", "a refusal about another image", "not about the version", func(a *publicationAttempt) { a.Train.Image = "registry/x@sha256:0" }},
		{"read-diverges", "a refusal about another zone's gateway", "not about the version", func(a *publicationAttempt) { a.Train.ServiceTypeIdentifier = "spiffe://zone-b/gateway" }},
		{"read-diverges", "a refusal for another reason", "outcome", func(a *publicationAttempt) { a.Train.Outcome = "verified" }},
		{"read-diverges", "a refusal before TRAIN was asked", "outcome", func(a *publicationAttempt) { a.Train = nil }},
		{"read-diverges", "a refusal about another list", "another entry of TRAIN", func(a *publicationAttempt) { a.Train.Framework = "other.test" }},
		{"confirmed", "a proof in another entry", "another entry of TRAIN", func(a *publicationAttempt) { a.Train.UUID = "other" }},
		{"no-record", "a refusal that does not say the release's state", "not recorded", func(a *publicationAttempt) { a.Release.Before, a.Release.After = nil, nil }},
		{"no-record", "a refusal that does not say the pods", "not recorded", func(a *publicationAttempt) { a.Pods = beforeAfter{} }},
		{"no-record", "a refusal that does not say the attester", "not recorded", func(a *publicationAttempt) { a.Attester = beforeAfter{} }},
		{"no-record", "a refusal that does not say the material", "not recorded", func(a *publicationAttempt) { a.Material.Before, a.Material.After = nil, nil }},
		{"no-record", "a refusal without a reason", "not a refusal", func(a *publicationAttempt) { a.Message = "" }},
		{"no-record", "a refusal without an exit status", "not a refusal", func(a *publicationAttempt) { a.Exit = nil }},
		{"no-record", "a refusal nobody declared", "not a refusal", func(a *publicationAttempt) { a.Case = "something-else" }},
		{"no-record", "a form nobody declared", "not an attempt of the run", func(a *publicationAttempt) { a.Form = "helm" }},
		{"no-record", "a stage nobody declared", "not an attempt of the run", func(a *publicationAttempt) { a.Stage = "reinstall" }},
		{"confirmed", "a deployment without the proof", "proof", func(a *publicationAttempt) { a.Train = nil }},
		{"confirmed", "a deployment the publisher refused", "proof", func(a *publicationAttempt) { a.Train.Outcome = "not-published" }},
		{"confirmed", "a proof that read nothing back", "proof", func(a *publicationAttempt) { a.Train.After = nil }},
		{"confirmed", "a proof of another measurement", "proof", func(a *publicationAttempt) { a.Train.After = []string{zeros} }},
		{"confirmed", "a deployment that failed", "proof", func(a *publicationAttempt) { *a.Exit = 1 }},
		{"confirmed", "a deployment without an exit status", "proof", func(a *publicationAttempt) { a.Exit = nil }},
		{"confirmed", "a proof of another image", "not about the version", func(a *publicationAttempt) { a.Train.Image = "registry/x@sha256:0" }},
		{"confirmed", "a proof under another identity", "not about the version", func(a *publicationAttempt) { a.Train.ServiceTypeIdentifier = "spiffe://zone-b/gateway" }},
		{"confirmed", "a proof by another action", "not about the version", func(a *publicationAttempt) { a.Train.Action = "prune" }},
		{"confirmed", "a deployment that changed nothing", "revision", func(a *publicationAttempt) { a.Release.After = a.Release.Before }},
		{"confirmed", "a deployment with the old pods", "pod", func(a *publicationAttempt) { a.Pods.After = a.Pods.Before }},
		{"confirmed", "a pod that is not ready", "not a ready pod", func(a *publicationAttempt) { a.Pods.After[0].Ready = false }},
		{"confirmed", "a pod whose image names no digest", "ready pod of the image", func(a *publicationAttempt) { a.Pods.After[0].Image = "latest" }},
		{"confirmed", "a pod of another image", "ready pod of the image", func(a *publicationAttempt) { a.Pods.After[0].Image = "sha256:" + zeros }},
		{"confirmed", "one role only", "not of [egress ingress]", func(a *publicationAttempt) { a.Pods.After = a.Pods.After[:1] }},
		{"confirmed", "the attester left on the old", "attester", func(a *publicationAttempt) { a.Attester.After = a.Attester.Before }},
		{"confirmed", "the attester without its server", "not of [cmcd estserver]", func(a *publicationAttempt) { a.Attester.After = a.Attester.After[:1] }},
		{"confirmed", "the material left on the old", "material is not new", func(a *publicationAttempt) { a.Material.After = a.Material.Before }},
		{"confirmed", "the other stage's revision as a base", "not an attempt", func(a *publicationAttempt) { *a.Release.Before += 2; *a.Release.After += 2 }},
	}
	forms := map[string][]change{
		"publish": {
			{"write-refused", "a write that failed otherwise", "did not answer", func(a *publicationAttempt) { *a.Train.TSPA.Status = 500 }},
			{"read-diverges", "a write the server did not accept", "did not answer", func(a *publicationAttempt) { *a.Train.TSPA.Status = 500 }},
			{"read-diverges", "a write that was never sent", "did not answer", func(a *publicationAttempt) { a.Train.TSPA.Status = nil }},
			{"read-diverges", "a refusal with the measurement in the list before", "with the measurement in the list", func(a *publicationAttempt) { a.Train.Before = a.Train.After }},
			{"confirmed", "a measurement already in the list", "before this deployment published it", func(a *publicationAttempt) { a.Train.Before = a.Train.After }},
		},
		"verify": {
			{"not-published-yet", "a refusal with the measurement in the list", "with the measurement in the list", func(a *publicationAttempt) {
				a.Train.After = []string{committed.versions[a.Stage].Measurement.Value}
			}},
			{"confirmed", "a deployment that wrote to the list", "wrote to the list", func(a *publicationAttempt) { a.Train.TSPA.Status = new(int) }},
		},
	}
	for form, more := range forms {
		for stage := range publicationVersions {
			for _, c := range append(slices.Clone(changes), more...) {
				refused(form+", "+stage+", "+c.name, c.say, func(attempts []publicationAttempt) []publicationAttempt {
					c.do(&attempts[at(attempts, form, stage, c.at)])
					return attempts
				})
			}
			// Every refusal of the form is needed, as a refusal, and for what that case is refused for.
			for name := range publicationRefusals[form] {
				what := form + ", " + stage + ", " + name
				refused(what+" left out", name, func(attempts []publicationAttempt) []publicationAttempt {
					i := at(attempts, form, stage, name)
					return slices.Delete(attempts, i, i+1)
				})
				refused(what+" deployed", "not a refusal", func(attempts []publicationAttempt) []publicationAttempt {
					*attempts[at(attempts, form, stage, name)].Exit = 0
					return attempts
				})
				refused(what+" for another reason", "not a refusal", func(attempts []publicationAttempt) []publicationAttempt {
					attempts[at(attempts, form, stage, name)].Message = "the cluster could not be reached"
					return attempts
				})
			}
			refused(form+", "+stage+" without the deployment", "", func(attempts []publicationAttempt) []publicationAttempt {
				i := at(attempts, form, stage, "confirmed")
				return slices.Delete(attempts, i, i+1)
			})
			// A refusal after the deployment shows nothing about the deployment.
			refused(form+", "+stage+" with a refusal after the deployment", "out of its order", func(attempts []publicationAttempt) []publicationAttempt {
				i, j := at(attempts, form, stage, "confirmed"), at(attempts, form, stage, "no-record")
				return append(attempts[:i+1:i+1], append([]publicationAttempt{attempts[j]}, attempts[i+1:]...)...)
			})
		}
		refused(form+": the upgrade before the install", "out of its order", func(attempts []publicationAttempt) []publicationAttempt {
			slices.SortStableFunc(attempts, func(a, b publicationAttempt) int { return strings.Compare(b.Stage, a.Stage) })
			return attempts
		})
		// The upgrade starts from both roles on the first version, the attester ready; the install from no gateway.
		for what, do := range map[string]func(*publicationAttempt){
			"one role":                   func(a *publicationAttempt) { a.Pods.Before = a.Pods.Before[:1] },
			"the gateway not ready":      func(a *publicationAttempt) { a.Pods.Before[0].Ready = false },
			"no attester":                func(a *publicationAttempt) { a.Attester.Before = nil },
			"an attester that is not up": func(a *publicationAttempt) { a.Attester.Before[0].Ready = false },
		} {
			refused(form+": an upgrade from "+what, "", func(attempts []publicationAttempt) []publicationAttempt {
				a := &attempts[at(attempts, form, "upgrade", "no-record")]
				do(a)
				a.Pods.After, a.Attester.After = a.Pods.Before, a.Attester.Before
				return attempts
			})
		}
		refused(form+": a first install with the gateway there", "already there", func(attempts []publicationAttempt) []publicationAttempt {
			a := &attempts[at(attempts, form, "install", "no-record")]
			a.Pods.Before = []gatewayPod{{Role: "egress", UID: "left", Ready: true}}
			a.Pods.After = a.Pods.Before
			return attempts
		})
	}
	first := committed.versions["install"]
	for name, m := range map[string][3]string{
		"a failed check":               {"verdict.txt", "PASS  publish, install, confirmed", "FAIL  publish, install, confirmed"},
		"an attempt without a verdict": {"verdict.txt", "PASS  publish, install, confirmed", "PASS  publish, install, something"},
		"a dirty tree":                 {"environment.json", `"dirty": false`, `"dirty": true`},
		"another proof":                {"environment.json", `"verify-train-publication"`, `"verify-atls-gateway"`},
		"another commit":               {"environment.json", first.Source.Commit, zeros[:40]},
		"another gateway image":        {"environment.json", first.digest(), "sha256:" + zeros},
		"a broken line":                {"publication.jsonl", `{"form":"verify"`, `{"form":"verify`},
		"no image":                     {"record-2.json", `"image"`, `"picture"`},
		"another component":            {"record-1.json", `"component": "atls-gateway"`, `"component": "connector"`},
		"another zone's identity":      {"record-1.json", "spiffe://zone-a/gateway", "spiffe://zone-b/gateway"},
		"another configuration":        {"record-1.json", first.Measurement.ConfigSha256, zeros},
		"a value that is not measured": {"record-2.json", committed.versions["upgrade"].Measurement.Value, zeros},
		"one image for both versions":  {"record-2.json", committed.versions["upgrade"].Image, first.Image},
		"one image under two names": {"record-2.json", committed.versions["upgrade"].Image,
			"registry.test/other@" + first.digest()},
		"a list nobody read behind the stale answer": {"verdict.txt", "verify, upgrade, read-diverges: the write was stored", "verify, upgrade, read-diverges: the write"},
	} {
		if _, err := readPublicationRecord(mutated(t, publicationRecordDir, m[0], m[1], m[2])); err == nil {
			t.Errorf("accepted a record with %s", name)
		}
	}
	if _, err := readPublicationRecord(""); err == nil || !strings.Contains(err.Error(), "BDD_ATLS_PUBLICATION_RECORD") {
		t.Errorf("no record: %v", err)
	}
}

// The handshake half: the peer's measurement comes from TRAIN and decides the channel.
func TestResolvedFromTRAINDecider(t *testing.T) {
	decides := func(dir string) error {
		r, err := readGatewayRecord(dir)
		if err != nil {
			return err
		}
		if err := r.resolvedFromTRAIN(); err != nil {
			return err
		}
		return r.refusedByTRAIN()
	}
	if err := decides(repoPath(resolvedRecordDir)); err != nil {
		t.Fatal(err)
	}
	if err := decides(repoPath(gatewayRecordDir)); err == nil {
		t.Error("accepted the record from before the gateways asked TRAIN")
	}
	for name, m := range map[string][3]string{
		"a channel without its entry":        {"decisions-a-ingress.jsonl", `,"train":{`, `,"untrained":{`},
		"an entry without an expected value": {"decisions-a-egress.jsonl", `"expectedCount":1`, `"expectedCount":0`},
		"no mismatch refusal":                {"decisions-b-ingress.jsonl", "CHAN-MEASUREMENT-MISMATCH", "CHAN-TRUST-UNREACHABLE"},
		"no refusal of a missing value":      {"decisions-b-egress.jsonl", "CHAN-MEASUREMENT-UNPUBLISHED", "CHAN-TRUST-UNREACHABLE"},
		"an answered mismatch":               {"calls.txt", "zone a -> zone b, mismatch: 000", "zone a -> zone b, mismatch: 200 x"},
		"an answered unpublished peer":       {"calls.txt", "zone b -> zone a, unpublished: 000", "zone b -> zone a, unpublished: 200 x"},
	} {
		if err := decides(mutated(t, resolvedRecordDir, m[0], m[1], m[2])); err == nil {
			t.Errorf("accepted a record with %s", name)
		}
	}
}
