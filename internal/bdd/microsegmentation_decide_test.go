package bdd

import (
	"errors"
	"strings"
	"testing"
)

const planeRecords = "docs/evidences/plane-separation-zones-2026-12-04"

func microSegmentationDecide(dir string) error {
	r, err := readPlaneRecord(dir)
	if err != nil {
		return err
	}
	return errors.Join(r.authorized(), r.blockedAndLogged())
}

// The ZT-49 decider refuses both zone records of 4 Dec as they stand: zone A's run failed probes (its
// callers could not be scheduled), zone B's failed one check (this commit's zone file renders no pair
// for the TRAIN writer's lane, which the zone runs). Zone B's matrix itself holds every traffic fact,
// so a copy with that one check read as passed is accepted, and that copy with any one fact taken out
// is refused.
func TestMicroSegmentationRecordDecider(t *testing.T) {
	a, b := planeRecords+"/zone-a", planeRecords+"/zone-b"
	for dir, want := range map[string]string{a: "a check failed", b: "train-writer-to-openbao: the umbrella rendered no NetworkPolicy pair"} {
		if err := microSegmentationDecide(repoPath(dir)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want an error naming %q", dir, err, want)
		}
	}
	held := mutated(t, b, "evidence.md", "- **FAIL**: row train-writer-to-openbao", "- PASS: row train-writer-to-openbao")
	if err := microSegmentationDecide(held); err != nil {
		t.Fatal(err)
	}
	for name, m := range map[string][3]string{
		"a dirty tree":                {"environment.json", `"dirty": false`, `"dirty": true`},
		"an interim trust domain":     {"environment.json", `"trustDomainInterim": false`, `"trustDomainInterim": true`},
		"a failed probe":              {"matrix.csv", `"denied(28)","network"`, `"200","network"`},
		"no legitimate caller served": {"matrix.csv", `"control channel","the caller's proxy counted`, `"control channel","the caller's proxy saw`},
		"no impostor denial line":     {"matrix.csv", `rbac_access_denied`, `allowed`},
		"no Hubble drop":              {"matrix.csv", "Policy denied DROPPED", "FORWARDED"},
		"no STRICT reset":             {"matrix.csv", `"denied(56)","mesh"`, `"denied(7)","mesh"`},
		"no management -> data line":  {"matrix.csv", `"management-to-data"`, `"catch-all"`},
	} {
		if err := microSegmentationDecide(mutated(t, held, m[0], m[1], m[2])); err == nil {
			t.Errorf("accepted a record with %s", name)
		}
	}
}
