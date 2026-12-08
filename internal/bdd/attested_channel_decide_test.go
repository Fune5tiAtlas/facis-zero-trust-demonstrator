package bdd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The deciders of the attested-channel rows accept the committed two-zone records and refuse each
// one with the fact a row rests on taken out.
const (
	gatewayRecordDir = "docs/evidences/attestation-provisioning-kind-2026-11-30"
	tamperRecordDir  = "docs/evidences/atls-train-tamper-kind-2026-12-04"
	// verdictRecordDir is the first tamper record with zone B's side of the refused handshakes
	// (ZT-68), its two-zone proof in gateway/.
	verdictRecordDir = "docs/evidences/atls-verdict-on-wire-kind-2026-12-03"
	// zoneRecordFixture is a fixture in the format of a record of the attested channel on the zones,
	// written by scripts/verify-atls-gateway/zone-record_test.sh: made-up values, not a run on the zones.
	zoneRecordFixture = "internal/bdd/testdata/attested-channel-zones"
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
	for _, dir := range []string{gatewayRecordDir, "docs/evidences/atls-gateway-kind-2026-11-25", verdictRecordDir + "/gateway"} {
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

func zoneDecides(dir string) error {
	r, err := readZoneRecord(dir)
	if err != nil {
		return err
	}
	return r.channel()
}

// ZT-31: the zone record's decider accepts the fixture (made-up values, not a run on the zones) and
// refuses a copy with any one fact the row rests on changed, naming the fact; a record of the
// two-zone run on kind is not a zone record.
func TestZoneRecordDecider(t *testing.T) {
	if err := zoneDecides(repoPath(zoneRecordFixture)); err != nil {
		t.Fatalf("the fixture %s was refused: %v", zoneRecordFixture, err)
	}
	const pattern = "0123456789abcdef"
	for name, m := range map[string][4]string{
		"a binding at one end":       {"decisions-b-ingress.jsonl", `"binding":"` + pattern, `"binding":"fedcba9876543210`, "binding"},
		"the TLS version":            {"decisions-a-egress.jsonl", `"tlsVersion":772`, `"tlsVersion":771`, "TLS 1.3"},
		"the reason":                 {"decisions-b-ingress.jsonl", `"reason":"mutual_attestation"`, `"reason":"server_attestation"`, "reason"},
		"the peer":                   {"decisions-a-egress.jsonl", `"peer":"spiffe://zone-b.`, `"peer":"spiffe://zone-c.`, "peer"},
		"the TRAIN entry removed":    {"decisions-b-ingress.jsonl", `,"train":{`, `,"untrained":{`, "TRAIN"},
		"an image digest removed":    {"environment.json", `"zone-b": "sha256:`, `"zone-b": "`, "image digest"},
		"a FAIL line in the verdict": {"verdict.txt", "PASS  zone B ingress", "FAIL  zone B ingress", "FAIL line"},
		"the kind run's proof name":  {"environment.json", `"attested-channel-zones"`, `"verify-atls-gateway"`, "proof"},
		"a failure counted":          {"environment.json", `"failures": 0`, `"failures": 1`, "failures"},
		"the verdict not passed":     {"verdict.txt", "verdict: all checks passed", "verdict: 1 check(s) failed", "did not pass"},
		"no channel at zone A's end": {"decisions-a-egress.jsonl", `"decision":"established"`, `"decision":"refused"`, "no established decision"},
		"the binding not 32 bytes":   {"decisions-a-egress.jsonl", `"binding":"` + pattern, `"binding":"`, "binding"},
	} {
		err := zoneDecides(mutated(t, zoneRecordFixture, m[0], m[1], m[2]))
		if err == nil {
			t.Errorf("accepted the fixture with %s", name)
		} else if !strings.Contains(err.Error(), m[3]) {
			t.Errorf("%s: the refusal does not name %q: %v", name, m[3], err)
		}
	}
	if err := zoneDecides(repoPath(gatewayRecordDir)); err == nil {
		t.Error("accepted a record of the two-zone run on kind as a zone record")
	}
	if err := zoneDecides(""); err == nil || !strings.Contains(err.Error(), "BDD_ATLS_ZONE_RECORD") {
		t.Errorf("no record: %v", err)
	}
}
