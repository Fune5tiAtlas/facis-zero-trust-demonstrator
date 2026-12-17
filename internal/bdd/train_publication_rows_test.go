package bdd

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
)

// ZT-35 has two halves, each decided from its own record on kind:
//
//	BDD_ATLS_PUBLICATION_RECORD  the --out directory of scripts/verify-atls-gateway/verify.sh --kind
//	                             --publication: the deployment of the gateway, both roles, waits for its
//	                             measurement in TRAIN, on an install and on an upgrade, and so does the
//	                             attester, whose new material changes what a running gateway presents
//	BDD_ATLS_GATEWAY_RECORD      the two-zone proof: at the connection each gateway resolves the peer's
//	                             measurement from TRAIN, and zone B's, in both roles, refuse one that is
//	                             missing or differs
//
// A missing record fails the scenario and is named.

// publicationAttempt is one line of publication.jsonl: one run of the installer's command for the
// gateway's release, with the release, the pods of both roles, the attester's pods and its material before
// and after it.
type publicationAttempt struct {
	Form    string
	Stage   string
	Case    string
	Exit    *int
	Message string
	Train   *struct {
		Action, Outcome, Image, UUID, Framework string
		ServiceTypeIdentifier                   string
		Before, After                           []string
		TSPA                                    struct{ Status *int }
	}
	Release  struct{ Before, After *int } `json:"release_revision"`
	Pods     beforeAfter                  `json:"pods"`
	Attester beforeAfter                  `json:"attester"`
	Material struct{ Before, After []materialObject }
}

// recorded: the line holds the state before and after. "Nothing there" is written as 0 and as an empty
// list; a state nobody read is absent, and absent is not the same as before.
func (a publicationAttempt) recorded() bool {
	return a.Release.Before != nil && a.Release.After != nil && a.Pods.Before != nil && a.Pods.After != nil &&
		a.Attester.Before != nil && a.Attester.After != nil && a.Material.Before != nil && a.Material.After != nil
}

type beforeAfter struct{ Before, After []gatewayPod }

// materialObject is the Secret or the ConfigMap of the attester's material: every write is another version.
type materialObject struct{ Name, Version string }

type gatewayPod struct {
	Role, UID, Name, Image string
	Ready                  bool
}

func (a publicationAttempt) name() string { return a.Form + ", " + a.Stage + ", " + a.Case }

// publicationRefusal is why a case must have been refused: words of the installer's message and, where the
// step got as far as asking TRAIN, the publisher's outcome and the status the list's server answered the
// write with, one of those given (none: nothing was written).
type publicationRefusal struct {
	says, outcome string
	status        []int
}

// publicationRefusals are the cases of each form that must have been refused.
var publicationRefusals = func() map[string]map[string]publicationRefusal {
	unproven := func(outcome string, status ...int) publicationRefusal {
		return publicationRefusal{"not proven published in TRAIN (outcome: " + outcome + ")", outcome, status}
	}
	noRecord := publicationRefusal{says: "deployed only with its measurement in TRAIN"}
	image := publicationRefusal{says: "not of the image this release runs"}
	configuration := publicationRefusal{says: "not of the attestation material this run delivers"}
	return map[string]map[string]publicationRefusal{
		"publish": {
			"no-record": noRecord, "record-of-another-image": image, "record-of-another-configuration": configuration,
			"train-unreachable": unproven("transport-failure"), "write-refused": unproven("write-rejected", 403),
			"write-ignored": unproven("write-unconfirmed", 200), "read-diverges": unproven("not-published", 200, 201),
		},
		"verify": {
			"no-record": noRecord, "record-of-another-image": image, "record-of-another-configuration": configuration,
			"train-unreachable": unproven("transport-failure"), "not-published-yet": unproven("not-published"),
			"read-diverges": unproven("not-published"),
		},
	}
}()

// publicationVersions are the two versions the run deploys: the first installed, the second the upgrade.
var publicationVersions = map[string]string{"install": "record-1.json", "upgrade": "record-2.json"}

// publicationVersion is a version's measurement record: what runs, and its measurement under test.
type publicationVersion struct {
	Component, Zone, ServiceTypeIdentifier, Image string
	Measurement                                   struct{ Value, ConfigSha256, RootfsSha256 string }
	Source                                        struct{ Commit string }
}

func (v publicationVersion) digest() string { return v.Image[strings.LastIndex(v.Image, "@")+1:] }

// measured: the value is the one its configuration and root file system give (sha256 of the two digests).
func (v publicationVersion) measured() bool {
	raw, err := hex.DecodeString(v.Measurement.ConfigSha256 + v.Measurement.RootfsSha256)
	return err == nil && len(raw) == 2*sha256.Size && fmt.Sprintf("%x", sha256.Sum256(raw)) == v.Measurement.Value
}

func readPublicationVersions(dir string) (map[string]publicationVersion, error) {
	versions := map[string]publicationVersion{}
	for stage, name := range publicationVersions {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, err
		}
		var v publicationVersion
		if err := json.Unmarshal(raw, &v); err != nil {
			return nil, fmt.Errorf("%s/%s: %w", dir, name, err)
		}
		if i := strings.LastIndex(v.Image, "@"); i < 0 || !imageDigest.MatchString(v.Image[i+1:]) || !v.measured() {
			return nil, fmt.Errorf("%s/%s: no image by digest, or a measurement that is not its configuration's", dir, name)
		}
		if v.Component != "atls-gateway" || v.Zone == "" || v.ServiceTypeIdentifier != "spiffe://"+v.Zone+"/gateway" || v.Source.Commit == "" {
			return nil, fmt.Errorf("%s/%s: not the record of a zone's gateway", dir, name)
		}
		versions[stage] = v
	}
	a, b := versions["install"], versions["upgrade"]
	if a.digest() == b.digest() || a.Measurement.Value == b.Measurement.Value {
		return nil, fmt.Errorf("%s: the upgrade is to the same image or the same measurement", dir)
	}
	if a.Zone != b.Zone || a.Source != b.Source {
		return nil, fmt.Errorf("%s: the two versions are not of one zone and one commit", dir)
	}
	return versions, nil
}

// publicationRecord is the committed run: its attempts in order, and the version of each stage.
type publicationRecord struct {
	attempts []publicationAttempt
	versions map[string]publicationVersion
}

func readPublicationRecord(dir string) (*publicationRecord, error) {
	if dir == "" {
		return nil, errors.New("the row needs BDD_ATLS_PUBLICATION_RECORD, the --out directory of scripts/verify-atls-gateway/verify.sh --kind --publication")
	}
	if err := passedRun(dir, "verify-train-publication"); err != nil {
		return nil, err
	}
	lines, err := readLines(filepath.Join(dir, "publication.jsonl"))
	if err != nil {
		return nil, err
	}
	attempts := make([]publicationAttempt, len(lines))
	for i, line := range lines {
		if err := json.Unmarshal([]byte(line), &attempts[i]); err != nil {
			return nil, fmt.Errorf("%s/publication.jsonl, line %d: %w", dir, i+1, err)
		}
	}
	versions, err := readPublicationVersions(dir)
	if err != nil {
		return nil, err
	}
	// The run's own verdict names every attempt, and its environment the commit the records were made at.
	verdict, err := os.ReadFile(filepath.Join(dir, "verdict.txt"))
	if err != nil {
		return nil, err
	}
	for _, a := range attempts {
		if !strings.Contains(string(verdict), "\nPASS  "+a.name()) {
			return nil, fmt.Errorf("%s/verdict.txt: no line of %s", dir, a.name())
		}
		// What the list held while its readers were given another answer is only in the verdict.
		if a.Case == "read-diverges" && !strings.Contains(string(verdict), "\nPASS  "+a.name()+": the write was stored and readers were still given") {
			return nil, fmt.Errorf("%s/verdict.txt: %s without the list that held the write", dir, a.name())
		}
	}
	raw, err := os.ReadFile(filepath.Join(dir, "environment.json"))
	if err != nil {
		return nil, err
	}
	var env struct {
		Commit string
		Images map[string]string
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("%s/environment.json: %w", dir, err)
	}
	if v := versions["install"]; env.Commit != v.Source.Commit || !strings.HasSuffix(v.Image, "@"+env.Images["atls-gateway"]) {
		return nil, fmt.Errorf("%s: environment.json is of another commit or image than the records", dir)
	}
	return &publicationRecord{attempts, versions}, nil
}

// publishedBeforeDeployed decides the record: in each form, a first install and then an upgrade of the
// gateway's release went ahead exactly once, on the publisher's proof of that version's measurement, after
// every refusal of the form had left the release, the pods of both roles, the attester and its material as
// they were.
func (r *publicationRecord) publishedBeforeDeployed() error {
	type stage struct{ form, name string }
	left := map[stage]map[string]bool{}
	for form, refusals := range publicationRefusals {
		for name := range publicationVersions {
			left[stage{form, name}] = map[string]bool{}
			for refusal := range refusals {
				left[stage{form, name}][refusal] = true
			}
		}
	}
	last := map[string]publicationAttempt{} // the form's attempt before this one
	deployed := map[stage]bool{}
	entry := "" // the one entry of the one list every attempt asks about
	for _, a := range r.attempts {
		at, install := stage{a.Form, a.Stage}, stage{a.Form, "install"}
		if left[at] == nil || deployed[at] || (a.Stage == "upgrade" && !deployed[install]) {
			return fmt.Errorf("%s: not an attempt of the run, or out of its order", a.name())
		}
		if !a.recorded() {
			return fmt.Errorf("%s: the state before or after it is not recorded", a.name())
		}
		if err := a.startsFrom(last[a.Form], r.versions); err != nil {
			return err
		}
		if a.Train != nil {
			if asked := a.Train.Framework + " " + a.Train.UUID; entry == "" {
				entry = asked
			} else if asked != entry {
				return fmt.Errorf("%s: asked about another entry of TRAIN (%s) than the attempts before it (%s)", a.name(), asked, entry)
			}
		}
		version := r.versions[a.Stage]
		if a.Case == "confirmed" {
			if err := a.wentAhead(version); err != nil {
				return err
			}
			deployed[at] = true
		} else {
			if err := a.refusedAsItWas(version); err != nil {
				return err
			}
			delete(left[at], a.Case)
		}
		last[a.Form] = a
	}
	for at, refusals := range left {
		if !deployed[at] || len(refusals) > 0 {
			return fmt.Errorf("%s, %s: the record holds no confirmed deployment (%t) or lacks refusals %v", at.form, at.name, deployed[at], refusals)
		}
	}
	return nil
}

// startsFrom: the first install starts with no pod of the gateway, the upgrade with both roles on the first
// version and the attester, and every attempt from what the form's attempt before it left.
func (a publicationAttempt) startsFrom(last publicationAttempt, versions map[string]publicationVersion) error {
	revision := map[string]int{"install": 0, "upgrade": 1}[a.Stage]
	if *a.Release.Before != revision {
		return fmt.Errorf("%s: not an attempt at the %s of revision %d", a.name(), a.Stage, revision+1)
	}
	if last.Form != "" && (!samePods(last.Pods.After, a.Pods.Before) || !samePods(last.Attester.After, a.Attester.Before) || !reflect.DeepEqual(last.Material.After, a.Material.Before)) {
		return fmt.Errorf("%s: does not start from what %s left", a.name(), last.name())
	}
	if a.Stage == "install" {
		if len(a.Pods.Before) != 0 {
			return fmt.Errorf("%s: a first install with the gateway already there", a.name())
		}
		return nil
	}
	if err := podsOf(a.Pods.Before, versions["install"].Image, "egress", "ingress"); err != nil {
		return fmt.Errorf("%s: before the upgrade: %w", a.name(), err)
	}
	if err := podsOf(a.Attester.Before, "", "cmcd", "estserver"); err != nil {
		return fmt.Errorf("%s: before the upgrade, the attester: %w", a.name(), err)
	}
	return nil
}

// samePods: the same pods, whether or not they are ready at that moment.
func samePods(a, b []gatewayPod) bool {
	return slices.EqualFunc(a, b, func(p, q gatewayPod) bool { return p.UID == q.UID && p.Role == q.Role && p.Image == q.Image })
}

// podsOf: ready pods of the roles and no other, each of the image when one is given.
func podsOf(pods []gatewayPod, image string, roles ...string) error {
	found := map[string]bool{}
	for _, p := range pods {
		if p.UID == "" || !p.Ready || (image != "" && (!imageDigest.MatchString(p.Image) || !strings.HasSuffix(image, "@"+p.Image))) {
			return fmt.Errorf("pod %s is not a ready pod of the image %s", p.Name, image)
		}
		found[p.Role] = true
	}
	if got := slices.Sorted(maps.Keys(found)); !slices.Equal(got, roles) {
		return fmt.Errorf("the pods are of %v, not of %v", got, roles)
	}
	return nil
}

// asked: the publisher's line is of this form's action, on the version's image, under the gateway's identity.
func (a publicationAttempt) asked(version publicationVersion) error {
	if t := a.Train; t.Action != a.Form || t.Image != version.Image || t.ServiceTypeIdentifier != version.ServiceTypeIdentifier || t.UUID == "" || t.Framework == "" {
		return fmt.Errorf("%s: TRAIN was asked to %s %s of %s, not about the version", a.name(), t.Action, t.Image, t.ServiceTypeIdentifier)
	}
	return nil
}

// answered: the list's server answered the publisher's write with one of the statuses; none given, nothing
// was written.
func (a publicationAttempt) answered(statuses ...int) bool {
	if got := a.Train.TSPA.Status; got != nil {
		return slices.Contains(statuses, *got)
	}
	return len(statuses) == 0
}

func (a publicationAttempt) refusedAsItWas(version publicationVersion) error {
	want, known := publicationRefusals[a.Form][a.Case]
	got := ""
	if a.Train != nil {
		got = a.Train.Outcome
	}
	switch {
	case !known || a.Exit == nil || *a.Exit == 0 || !strings.Contains(a.Message, want.says):
		return fmt.Errorf("%s: not a refusal the row knows (%q)", a.name(), a.Message)
	case got != want.outcome:
		return fmt.Errorf("%s: the publisher's outcome is %q, not %q", a.name(), got, want.outcome)
	case *a.Release.Before != *a.Release.After || !reflect.DeepEqual(a.Pods.Before, a.Pods.After):
		return fmt.Errorf("%s: the refusal did not leave the release and its pods as they were", a.name())
	case !reflect.DeepEqual(a.Attester.Before, a.Attester.After) || !reflect.DeepEqual(a.Material.Before, a.Material.After):
		return fmt.Errorf("%s: the refusal did not leave the attester and its material as they were", a.name())
	}
	if a.Train == nil {
		return nil
	}
	if err := a.asked(version); err != nil {
		return err
	}
	if a.Case != "train-unreachable" && !a.answered(want.status...) {
		return fmt.Errorf("%s: the list's server did not answer the write as the case needs (%v)", a.name(), want.status)
	}
	// What was refused is a measurement readers of the list were not given.
	if slices.Contains(a.Train.Before, version.Measurement.Value) || (a.Form == "verify" && slices.Contains(a.Train.After, version.Measurement.Value)) {
		return fmt.Errorf("%s: refused with the measurement in the list", a.name())
	}
	return nil
}

func (a publicationAttempt) wentAhead(version publicationVersion) error {
	proof, value := map[string]string{"publish": "published", "verify": "verified"}[a.Form], version.Measurement.Value
	if a.Exit == nil || *a.Exit != 0 || a.Train == nil || a.Train.Outcome != proof || !slices.Contains(a.Train.After, value) {
		return fmt.Errorf("%s: without the publisher's proof %q of the version's measurement", a.name(), proof)
	}
	if err := a.asked(version); err != nil {
		return err
	}
	if a.Form == "publish" && (slices.Contains(a.Train.Before, value) || !a.answered(200, 201)) {
		return fmt.Errorf("%s: the measurement was in the list before this deployment published it", a.name())
	}
	if a.Form == "verify" && !a.answered() {
		return fmt.Errorf("%s: the deployment wrote to the list another writer keeps", a.name())
	}
	if *a.Release.After != *a.Release.Before+1 {
		return fmt.Errorf("%s: revision %d to %d", a.name(), *a.Release.Before, *a.Release.After)
	}
	// The run that went ahead is the one that brings the attester to the new material: what the refusals
	// left alone is what this one changed.
	for what, pods := range map[string]beforeAfter{"gateway": a.Pods, "attester": a.Attester} {
		for _, p := range pods.After {
			if slices.ContainsFunc(pods.Before, func(b gatewayPod) bool { return b.UID == p.UID }) {
				return fmt.Errorf("%s: %s pod %s is not a new pod", a.name(), what, p.Name)
			}
		}
	}
	if len(a.Material.After) != 2 || slices.ContainsFunc(a.Material.After, func(m materialObject) bool { return m.Version == "" || slices.Contains(a.Material.Before, m) }) {
		return fmt.Errorf("%s: the attester's material is not new: %v", a.name(), a.Material)
	}
	if err := podsOf(a.Attester.After, "", "cmcd", "estserver"); err != nil {
		return fmt.Errorf("%s: after the deployment, the attester: %w", a.name(), err)
	}
	if err := podsOf(a.Pods.After, version.Image, "egress", "ingress"); err != nil {
		return fmt.Errorf("%s: after the deployment: %w", a.name(), err)
	}
	return nil
}

// resolvedFromTRAIN: each channel recorded at either end names the TRAIN entry whose measurement
// vouched for the peer, and the entry is one per peer.
func (r *gatewayRecord) resolvedFromTRAIN() error {
	for key, events := range r.decisions {
		n, entries := 0, map[string]bool{}
		for _, e := range events {
			if e.Decision != "established" {
				continue
			}
			if e.Train == nil || e.Train.EntryUUID == "" || e.Train.TrustList == "" || e.Train.ExpectedCount < 1 {
				return fmt.Errorf("%s/decisions-%s.jsonl: a channel without the TRAIN entry of its peer", r.dir, key)
			}
			n++
			entries[e.Train.EntryUUID] = true
		}
		if n == 0 || len(entries) != 1 {
			return fmt.Errorf("%s/decisions-%s.jsonl: %d channel(s), %d TRAIN entries; want channels vouched for by one", r.dir, key, n, len(entries))
		}
	}
	return nil
}

// refusedByTRAIN: with the peer's published measurement another one, and with none published, both of
// zone B's roles refused the peer and neither caller got an answer.
func (r *gatewayRecord) refusedByTRAIN() error {
	for what, code := range map[string]string{"mismatch": "CHAN-MEASUREMENT-MISMATCH", "unpublished": "CHAN-MEASUREMENT-UNPUBLISHED"} {
		for key, direction := range map[string]string{"b-ingress": "zone a -> zone b", "b-egress": "zone b -> zone a"} {
			refused := false
			for _, e := range r.decisions[key] {
				refused = refused || (e.Decision == "refused" && e.Code == code && e.Peer == "spiffe://zone-a/gateway")
			}
			if !refused {
				return fmt.Errorf("%s/decisions-%s.jsonl: no refusal %s of zone A's gateway", r.dir, key, code)
			}
			if got := r.call(direction + ", " + what + ": "); !strings.HasPrefix(got, "000") {
				return fmt.Errorf("%s: %s, %s: the caller was answered %q", r.dir, direction, what, got)
			}
		}
	}
	return nil
}

func (c *channelRows) loadPublication() error {
	return c.check(func() error {
		dir := recordDir("BDD_ATLS_PUBLICATION_RECORD")
		c.report = append(c.report, "publication record: "+dir)
		r, err := readPublicationRecord(dir)
		if err != nil {
			return err
		}
		c.publication = r
		return r.publishedBeforeDeployed()
	})
}
