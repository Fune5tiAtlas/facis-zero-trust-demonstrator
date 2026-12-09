package bdd

import (
	"strings"
	"testing"
)

// trustZoneRecords is the run of scripts/train-resolve/trust-zone-read.sh on zones A and B of
// 9 December 2026.
const trustZoneRecords = "docs/evidences/bdd-zt-003-2026-12-09"

func trustZoneDecide(dirs ...string) error {
	var records []*trustZoneRecord
	for _, dir := range dirs {
		r, err := readTrustZoneRecord(dir)
		if err != nil {
			return err
		}
		records = append(records, r)
	}
	return decideTrustZone(records)
}

// The ZT-03 decider accepts the two zones' records of 9 December, and refuses them when either half
// of the Then is missing, when the two records do not come from two cluster contexts, and with any
// other fact taken out.
func TestTrustZoneRecordDecider(t *testing.T) {
	a, b := repoPath(trustZoneRecords+"/zone-a"), repoPath(trustZoneRecords+"/zone-b")
	if err := trustZoneDecide(a, b); err != nil {
		t.Fatal(err)
	}
	ra, err := readTrustZoneRecord(a)
	if err != nil {
		t.Fatal(err)
	}
	rb, err := readTrustZoneRecord(b)
	if err != nil {
		t.Fatal(err)
	}

	// The single-zone reads of 5 and 8 December name no cluster and are not one run.
	earlier := trustZoneDecide(repoPath("docs/evidences/train-read-zone-a-2026-12-08"), repoPath("docs/evidences/train-read-zone-b-2026-12-05"))
	for _, want := range []string{"does not name its cluster", "one cluster context", "not of one run on one commit", "of each other"} {
		if earlier == nil || !strings.Contains(earlier.Error(), want) {
			t.Errorf("the earlier single-zone records: %v, want an error naming %q", earlier, want)
		}
	}

	// One zone's record alone, and one zone's record twice, are not two zones.
	for name, dirs := range map[string][]string{"zone A alone": {a}, "zone B alone": {b}, "zone A twice": {a, a}, "no record": nil} {
		if err := trustZoneDecide(dirs...); err == nil {
			t.Errorf("accepted %s", name)
		}
	}

	const (
		env    = "environment.json"
		probes = "probe.jsonl"
		// A verification as probe.jsonl holds it, from the pointer to the outcome.
		peerOfA   = `"pointers":["zone-b.trust.facis.cloud"],"outcome":"accepted","fromCache":false,"expectedCount":1`
		peerOfB   = `"pointers":["zone-a.trust.facis.cloud"],"outcome":"accepted","fromCache":false,"expectedCount":1`
		unknown   = `"pointers":["zone-unknown.trust.facis.cloud"],"outcome":"refused","code":"CHAN-ZONE-UNKNOWN"`
		foreign   = `"pointers":["zone-c.trust.example"],"outcome":"refused","code":"CHAN-ZONE-UNKNOWN"`
		refusedAs = `,"outcome":"refused","code":"`
	)
	for name, m := range map[string]struct{ zone, file, old, new, want string }{
		// The Given: two zones in two cluster contexts.
		"both records from one cluster context": {b, env, `"context": "` + rb.env.Cluster.Context + `"`, `"context": "` + ra.env.Cluster.Context + `"`, "one cluster context"},
		"both records from one cluster":         {b, env, rb.env.Cluster.UID, ra.env.Cluster.UID, "one cluster (kube-system UID"},
		"a record that names no cluster":        {a, env, ra.env.Cluster.UID, "", "does not name its cluster"},
		"a cluster that is not the zone":        {a, env, `"trustDomain": "zone-a.trust.facis.cloud"`, `"trustDomain": "zone-b.trust.facis.cloud"`, "mesh trust domain"},
		"a resolver that is not ready":          {b, env, `"ready": "1/1"`, `"ready": "0/1"`, "resolver is not ready"},
		"a dirty tree":                          {a, env, `"uncommittedFiles": 0`, `"uncommittedFiles": 2`, "clean commit"},
		"two runs":                              {b, env, `"run": "` + rb.env.Run + `"`, `"run": "another"`, "one run"},
		"two commits":                           {b, env, rb.env.Commit, "0000000000000000000000000000000000000000", "one run on one commit"},
		"reads hours apart":                     {b, env, `"finishedAt": "` + rb.env.FinishedAt + `"`, `"finishedAt": "2026-12-09T23:59:59Z"`, "of each other"},
		"another framework":                     {b, env, `"framework": "trust.facis.cloud"`, `"framework": "other.example"`, "one relationship"},
		"a failed check":                        {a, "verdict.txt", "0 check(s) failed", "1 check(s) failed", "did not pass"},
		"a failed check line":                   {b, "verdict.txt", "PASS  a gateway in a zone outside", "FAIL  a gateway in a zone outside", "FAIL"},
		// The first half: each zone resolves the other.
		"zone A not resolving zone B":         {a, probes, `"outcome":"accepted"`, `"outcome":"refused","code":"CHAN-TRUST-UNREACHABLE"`, "zone a did not resolve zone b"},
		"zone B not resolving zone A":         {b, probes, `"outcome":"accepted"`, `"outcome":"refused","code":"CHAN-MEASUREMENT-UNPUBLISHED"`, "zone b did not resolve zone a"},
		"zone A answered from the cache only": {a, probes, peerOfA, strings.Replace(peerOfA, `"fromCache":false`, `"fromCache":true`, 1), "without a fresh resolution"},
		"zone B accepting without an entry":   {b, probes, peerOfB, strings.Replace(peerOfB, `"expectedCount":1`, `"expectedCount":0`, 1), "without a fresh resolution"},
		"zone A asking for another name":      {a, probes, peerOfA, strings.Replace(peerOfA, "zone-b.", "zone-x.", 1), "not for the name declared for zone b"},
		"the zones reading two trust lists":   {b, probes, `/trust.facis.cloud/trust-list"`, `/other.example/trust-list"`, "one trust list"},
		// The second half: a zone outside the relationship is not resolvable.
		"an undeclared zone resolved by zone A":   {a, probes, unknown, `"pointers":["zone-unknown.trust.facis.cloud"],"outcome":"accepted","expectedCount":1`, "outside the relationship"},
		"a foreign zone resolved by zone B":       {b, probes, foreign, `"pointers":["zone-c.trust.example"],"outcome":"accepted","expectedCount":1`, "outside the relationship"},
		"an outside zone that could not be asked": {a, probes, foreign, strings.Replace(foreign, zoneUnknown, "CHAN-TRUST-UNREACHABLE", 1), "outside the relationship"},
		"an outside zone with an entry found":     {b, probes, unknown, unknown + `,"entryUUID":"4989e45c-b9d1-56bd-8794-1a77faaba939"`, "outside the relationship"},
		"no undeclared zone of the framework":     {a, probes, `zone-unknown.trust.facis.cloud`, `zone-unknown.trust.example`, "that the framework does not declare"},
		"no zone of another domain":               {b, probes, `zone-c.trust.example`, `zone-c.trust.facis.cloud`, "of a domain outside"},
		"every refusal with another code":         {a, probes, refusedAs + zoneUnknown, refusedAs + "CHAN-TRUST-UNREACHABLE", "outside the relationship"},
	} {
		dirs := []string{mutated(t, m.zone, m.file, m.old, m.new), b}
		if m.zone == b {
			dirs = []string{a, dirs[0]}
		}
		if err := trustZoneDecide(dirs...); err == nil || !strings.Contains(err.Error(), m.want) {
			t.Errorf("%s: %v, want an error naming %q", name, err, m.want)
		}
	}
}
