package bdd

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// ZT-03 (Trust Zone), decided from the record of one run of scripts/train-resolve/trust-zone-read.sh:
// scripts/train-resolve/zone-read.sh on zone A and on zone B under one run identifier, each zone's
// own Trust Content Resolver asked through the gateway's verifier. The two zones' directories of the
// run are the row's input, one per zone.
//
// The trust relationship is the one the framework's trust-list file declares (its `zones`, which each
// record copies): a name is inside it when it is a declared zone domain, outside it otherwise.
//
//   - Given, two zones deployed as separate participants in isolated cluster contexts: two records of
//     one run on one clean commit, of two zones that name each other as the peer, read from two
//     kubectl contexts and two clusters (the UID each cluster gave for its kube-system namespace),
//     each cluster stating as its mesh trust domain the domain declared for its zone, each with its
//     own resolver ready;
//   - When, the relationship is exercised: each record holds an answered verification of the peer
//     zone's name and of names outside the relationship;
//   - Then, each zone resolves the other as an explicitly configured participant: in each record the
//     verification of the name declared for the peer zone was accepted from a fresh resolution (not
//     the cache) that found the peer's trust-list entry, both in one trust list;
//   - and a zone outside the relationship is not resolvable as a participant: in each record every
//     verification of a name that is not a declared zone was refused as CHAN-ZONE-UNKNOWN with no
//     entry found, for a zone under the framework's own domain that the framework does not declare
//     and for a zone of another domain.
//
// A refusal with another code does not count: CHAN-TRUST-UNREACHABLE says TRAIN could not be asked,
// not that the zone is absent from it.

// trustZoneRunWindow bounds the time between the two zones' reads of one run.
const trustZoneRunWindow = 15 * time.Minute

const zoneUnknown = "CHAN-ZONE-UNKNOWN"

// trustZoneProbe is one verification of the record's probe.jsonl (cmd/train-resolve-probe's record,
// with the case zone-read.sh ran it under).
type trustZoneProbe struct {
	Case          string   `json:"case"`
	Attempt       int      `json:"attempt"`
	Identity      string   `json:"identity"`
	Pointers      []string `json:"pointers"`
	Outcome       string   `json:"outcome"`
	Code          string   `json:"code"`
	FromCache     bool     `json:"fromCache"`
	ExpectedCount int      `json:"expectedCount"`
	EntryUUID     string   `json:"entryUUID"`
	TrustList     string   `json:"trustList"`
}

type declaredZone struct {
	Name   string `json:"name"`
	Domain string `json:"domain"`
}

// trustZoneRecord is zone-read.sh's record of one zone.
type trustZoneRecord struct {
	dir string
	env struct {
		Run       string `json:"run"`
		Zone      string `json:"zone"`
		Peer      string `json:"peer"`
		Framework string `json:"framework"`
		Cluster   struct {
			Context     string `json:"context"`
			UID         string `json:"uid"`
			TrustDomain string `json:"trustDomain"`
		} `json:"cluster"`
		Relationship struct {
			Zones []declaredZone `json:"zones"`
		} `json:"relationship"`
		Resolver struct {
			Ready string `json:"ready"`
		} `json:"resolver"`
		Commit           string `json:"commit"`
		UncommittedFiles *int   `json:"uncommittedFiles"`
		FinishedAt       string `json:"finishedAt"`
	}
	probes []trustZoneProbe
}

// readTrustZoneRecord reads one zone's record and refuses one whose own checks did not all pass.
func readTrustZoneRecord(dir string) (*trustZoneRecord, error) {
	r := &trustZoneRecord{dir: dir}
	verdict, err := readLines(filepath.Join(dir, "verdict.txt"))
	if err != nil {
		return nil, err
	}
	if len(verdict) == 0 || verdict[len(verdict)-1] != "0 check(s) failed" {
		return nil, fmt.Errorf("%s: the zone read did not pass", dir)
	}
	for _, line := range verdict {
		if strings.HasPrefix(line, "FAIL") {
			return nil, fmt.Errorf("%s: %s", dir, line)
		}
	}
	raw, err := os.ReadFile(filepath.Join(dir, "environment.json"))
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &r.env); err != nil {
		return nil, fmt.Errorf("%s/environment.json: %w", dir, err)
	}
	lines, err := readLines(filepath.Join(dir, "probe.jsonl"))
	if err != nil {
		return nil, err
	}
	for i, line := range lines {
		var p trustZoneProbe
		if err := json.Unmarshal([]byte(line), &p); err != nil {
			return nil, fmt.Errorf("%s/probe.jsonl line %d: %w", dir, i+1, err)
		}
		r.probes = append(r.probes, p)
	}
	return r, nil
}

// domain is the zone domain the relationship declares for a zone name, "" when it declares none.
func (r *trustZoneRecord) domain(zone string) string {
	for _, z := range r.env.Relationship.Zones {
		if z.Name == zone {
			return z.Domain
		}
	}
	return ""
}

// declared says whether a name is a zone domain of the relationship.
func (r *trustZoneRecord) declared(name string) bool {
	return slices.ContainsFunc(r.env.Relationship.Zones, func(z declaredZone) bool { return z.Domain == name })
}

// outside says whether a verification asked for a name outside the relationship: it has a pointer and
// none of its pointers is a declared zone domain.
func (r *trustZoneRecord) outside(p trustZoneProbe) bool {
	return len(p.Pointers) > 0 && !slices.ContainsFunc(p.Pointers, r.declared)
}

// participant: the record is one zone's, read from a named cluster that states the zone's declared
// domain as its own, with its resolver ready, on a clean commit.
func (r *trustZoneRecord) participant() error {
	e := r.env
	own, peer := r.domain(e.Zone), r.domain(e.Peer)
	var ready, want int
	_, _ = fmt.Sscanf(e.Resolver.Ready, "%d/%d", &ready, &want)
	switch {
	case e.Zone == "" || e.Peer == "" || e.Zone == e.Peer || e.Framework == "":
		return fmt.Errorf("%s: zone %q, peer %q, framework %q: not one zone's read of its peer", r.dir, e.Zone, e.Peer, e.Framework)
	case e.Cluster.Context == "" || e.Cluster.UID == "":
		return fmt.Errorf("%s: the record does not name its cluster (context %q, kube-system UID %q)", r.dir, e.Cluster.Context, e.Cluster.UID)
	case e.Run == "":
		return fmt.Errorf("%s: the record names no run", r.dir)
	case own == "" || peer == "" || own == peer:
		return fmt.Errorf("%s: the relationship declares %q for zone %s and %q for zone %s: two domains are needed", r.dir, own, e.Zone, peer, e.Peer)
	case e.Cluster.TrustDomain != own:
		return fmt.Errorf("%s: the cluster's mesh trust domain is %q, not %q, the domain declared for zone %s", r.dir, e.Cluster.TrustDomain, own, e.Zone)
	case want < 1 || ready != want:
		return fmt.Errorf("%s: the zone's resolver is not ready (%q)", r.dir, e.Resolver.Ready)
	case e.Commit == "" || e.UncommittedFiles == nil || *e.UncommittedFiles != 0:
		return fmt.Errorf("%s: not a run on a clean commit", r.dir)
	}
	return nil
}

// peerRead is the fresh verification of the peer zone's name: the first of the accepted case.
func (r *trustZoneRecord) peerRead() (trustZoneProbe, bool) {
	i := slices.IndexFunc(r.probes, func(p trustZoneProbe) bool { return p.Case == "accepted" && p.Attempt == 1 })
	if i < 0 {
		return trustZoneProbe{}, false
	}
	return r.probes[i], true
}

// exercised: the record holds an answered verification of the peer's name and of an outside name.
func (r *trustZoneRecord) exercised() error {
	p, ok := r.peerRead()
	if !ok || p.Outcome == "" {
		return fmt.Errorf("%s: no answered verification of zone %s's name", r.dir, r.env.Peer)
	}
	if !slices.ContainsFunc(r.probes, func(p trustZoneProbe) bool { return r.outside(p) && p.Outcome != "" }) {
		return fmt.Errorf("%s: no answered verification of a name outside the relationship", r.dir)
	}
	return nil
}

// resolvesPeer: the name declared for the peer zone was accepted from a fresh resolution that found
// the peer's entry in a trust list.
func (r *trustZoneRecord) resolvesPeer() error {
	want := r.domain(r.env.Peer)
	p, ok := r.peerRead()
	switch {
	case !ok:
		return fmt.Errorf("%s: zone %s did not ask for zone %s", r.dir, r.env.Zone, r.env.Peer)
	case !slices.Equal(p.Pointers, []string{want}) || !strings.HasPrefix(p.Identity, "spiffe://"+want+"/"):
		return fmt.Errorf("%s: zone %s asked for %s through %v, not for the name declared for zone %s (%s)", r.dir, r.env.Zone, p.Identity, p.Pointers, r.env.Peer, want)
	case p.Outcome != "accepted":
		return fmt.Errorf("%s: zone %s did not resolve zone %s: %s %s", r.dir, r.env.Zone, r.env.Peer, p.Outcome, p.Code)
	case p.FromCache || p.ExpectedCount < 1 || p.EntryUUID == "" || p.TrustList == "":
		return fmt.Errorf("%s: zone %s accepted zone %s without a fresh resolution of its trust-list entry (from the cache %v, %d expected value(s), entry %q, list %q)",
			r.dir, r.env.Zone, r.env.Peer, p.FromCache, p.ExpectedCount, p.EntryUUID, p.TrustList)
	}
	return nil
}

// refusesOutside: every name outside the relationship was refused as a zone unknown to TRAIN, with
// no entry found; one of them under the framework's own domain and one in another domain.
func (r *trustZoneRecord) refusesOutside() error {
	var errs []error
	undeclared, foreign := 0, 0
	for _, p := range r.probes {
		if !r.outside(p) {
			continue
		}
		if p.Outcome != "refused" || p.Code != zoneUnknown || p.FromCache || p.ExpectedCount != 0 || p.EntryUUID != "" {
			errs = append(errs, fmt.Errorf("%s: zone %s, %s (outside the relationship): %s %s, %d expected value(s), entry %q; want refused %s with nothing found",
				r.dir, r.env.Zone, p.Identity, p.Outcome, p.Code, p.ExpectedCount, p.EntryUUID, zoneUnknown))
			continue
		}
		if slices.ContainsFunc(p.Pointers, func(name string) bool { return strings.HasSuffix(name, "."+r.env.Framework) }) {
			undeclared++
		} else {
			foreign++
		}
	}
	if undeclared == 0 {
		errs = append(errs, fmt.Errorf("%s: zone %s refused no zone under %s that the framework does not declare", r.dir, r.env.Zone, r.env.Framework))
	}
	if foreign == 0 {
		errs = append(errs, fmt.Errorf("%s: zone %s refused no zone of a domain outside %s", r.dir, r.env.Zone, r.env.Framework))
	}
	return errors.Join(errs...)
}

// separateParticipants decides the Given: the two records are the two zones of one relationship,
// read in one run from two cluster contexts.
func separateParticipants(records []*trustZoneRecord) error {
	if len(records) != 2 {
		return fmt.Errorf("the row needs two records, one per zone: %d given", len(records))
	}
	a, b := records[0], records[1]
	errs := []error{a.participant(), b.participant()}
	if a.env.Zone == b.env.Zone || a.env.Peer != b.env.Zone || b.env.Peer != a.env.Zone {
		errs = append(errs, fmt.Errorf("the records are of zone %q (peer %q) and zone %q (peer %q): not two zones that name each other", a.env.Zone, a.env.Peer, b.env.Zone, b.env.Peer))
	}
	if a.env.Cluster.Context == b.env.Cluster.Context {
		errs = append(errs, fmt.Errorf("both records come from one cluster context (%q)", a.env.Cluster.Context))
	}
	if a.env.Cluster.UID == b.env.Cluster.UID {
		errs = append(errs, fmt.Errorf("both records come from one cluster (kube-system UID %q)", a.env.Cluster.UID))
	}
	if a.env.Framework != b.env.Framework || !slices.Equal(a.env.Relationship.Zones, b.env.Relationship.Zones) {
		errs = append(errs, errors.New("the two records do not declare one relationship (framework and zone domains)"))
	}
	if a.env.Run != b.env.Run || a.env.Commit != b.env.Commit {
		errs = append(errs, fmt.Errorf("the two records are not of one run on one commit (runs %q and %q)", a.env.Run, b.env.Run))
	}
	at, errA := time.Parse(time.RFC3339, a.env.FinishedAt)
	bt, errB := time.Parse(time.RFC3339, b.env.FinishedAt)
	if errA != nil || errB != nil || at.Sub(bt).Abs() > trustZoneRunWindow {
		errs = append(errs, fmt.Errorf("the two zones were not read within %s of each other (%q and %q)", trustZoneRunWindow, a.env.FinishedAt, b.env.FinishedAt))
	}
	return errors.Join(errs...)
}

// relationshipExercised decides the When.
func relationshipExercised(records []*trustZoneRecord) error {
	var errs []error
	for _, r := range records {
		errs = append(errs, r.exercised())
	}
	return errors.Join(errs...)
}

// eachResolvesTheOther decides the first half of the Then.
func eachResolvesTheOther(records []*trustZoneRecord) error {
	var errs []error
	lists := map[string]bool{}
	for _, r := range records {
		errs = append(errs, r.resolvesPeer())
		if p, ok := r.peerRead(); ok {
			lists[p.TrustList] = true
		}
	}
	if len(lists) != 1 {
		errs = append(errs, fmt.Errorf("the zones did not resolve each other in one trust list (%d seen)", len(lists)))
	}
	return errors.Join(errs...)
}

// outsideNotResolvable decides the second half of the Then.
func outsideNotResolvable(records []*trustZoneRecord) error {
	var errs []error
	for _, r := range records {
		errs = append(errs, r.refusesOutside())
	}
	return errors.Join(errs...)
}

// decideTrustZone decides the row from the two zones' records.
func decideTrustZone(records []*trustZoneRecord) error {
	if err := separateParticipants(records); err != nil {
		return err
	}
	return errors.Join(relationshipExercised(records), eachResolvesTheOther(records), outsideNotResolvable(records))
}
