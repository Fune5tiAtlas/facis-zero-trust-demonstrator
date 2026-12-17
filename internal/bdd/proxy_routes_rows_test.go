package bdd

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/cucumber/godog"
	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/connectorgateway"
)

// ZT-34 runs scripts/verify-atls-gateway/routes.sh: one kind cluster (claude-zt34, created and
// deleted by the script) with Cilium and Istio, the attested ingress installed once from Helm and
// routed by Ingress resources, the peer connector and the attesters on the host. Cluster mode, since
// the proof owns a kind cluster; never a zone context.
type proxyRoutesProof struct {
	dry bool
	dir string
	err error
}

func (p *proxyRoutesProof) applied() error {
	if p.dry {
		return godog.ErrSkip
	}
	root := repoPath("bundles/bdd/evidence/bdd-zt-034/local")
	if err := os.MkdirAll(root, 0o755); err != nil {
		return err
	}
	dir, err := os.MkdirTemp(root, time.Now().UTC().Format("20060102T150405Z")+"-")
	if err != nil {
		return err
	}
	p.dir = filepath.Join(dir, "routes")
	log, err := os.Create(filepath.Join(dir, "runner.log"))
	if err != nil {
		return err
	}
	defer func() { _ = log.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", repoPath("scripts/verify-atls-gateway/routes.sh"), "--out", p.dir)
	cmd.Dir = repoPath(".")
	cmd.Stdout, cmd.Stderr = log, log
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM) }
	cmd.WaitDelay = 30 * time.Second
	p.err = cmd.Run()
	return nil
}

func (p *proxyRoutesProof) connected() error {
	if p.dry {
		return godog.ErrSkip
	}
	if p.err != nil {
		return fmt.Errorf("the route proof failed: %w; see %s", p.err, filepath.Dir(p.dir))
	}
	return nil
}

func (p *proxyRoutesProof) routed() error {
	if p.dry {
		return godog.ErrSkip
	}
	return decideProxyRoutes(p.dir)
}

// proxyRoutesChecks are the verdict lines the proof must hold, each PASS.
var proxyRoutesChecks = []string{"none", "create", "change", "delete", "invalid", "refusal", "control", "mesh"}

// decideProxyRoutes reads the proof's output: every check passed, and the gateway's own decisions
// show the Ingress-driven route to the in-mesh backend over a mutually attested TLS 1.3 channel,
// its retarget and removal, and refusals of a peer that cannot be attested.
func decideProxyRoutes(dir string) error {
	verdict, err := os.ReadFile(filepath.Join(dir, "verdict.txt"))
	if err != nil {
		return err
	}
	for _, check := range proxyRoutesChecks {
		if !bytes.Contains(verdict, []byte("PASS  "+check+":")) {
			return fmt.Errorf("check %q did not pass", check)
		}
	}
	if bytes.Contains(verdict, []byte("FAIL")) {
		return fmt.Errorf("a check failed")
	}
	events, err := readEvents(filepath.Join(dir, "gateway-ingress.jsonl"))
	if err != nil {
		return err
	}
	var applied []string
	var removed, established bool
	for _, e := range events {
		switch {
		case e.Decision == "route_applied" && e.Route != nil:
			applied = append(applied, e.Route.Target)
		case e.Decision == "route_removed":
			removed = true
		case e.Decision == "established" && e.Peer == "spiffe://a/gateway" && e.TLSVersion == 0x0304:
			established = true
		}
	}
	const a, b = "echo-a.ztd-data.svc.cluster.local.:8080", "echo-b.ztd-data.svc.cluster.local.:8080"
	if len(applied) < 2 || applied[0] != a || applied[1] != b || !removed || !established {
		return fmt.Errorf("the gateway's records do not show an attested channel routed to %s, retargeted to %s and removed: applied %v", a, b, applied)
	}
	refusals, err := readEvents(filepath.Join(dir, "refusal-decisions.jsonl"))
	if err != nil {
		return err
	}
	unattested := 0
	for _, e := range refusals {
		if e.Decision == "established" {
			return fmt.Errorf("a channel was established during the refusal step")
		}
		if e.Decision == "refused" && e.Reason == "atls: peer not attested" {
			unattested++
		}
	}
	if unattested == 0 {
		return fmt.Errorf("no refusal of a peer that cannot be attested")
	}
	return nil
}

func readEvents(path string) ([]connectorgateway.Event, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var out []connectorgateway.Event
	s := bufio.NewScanner(f)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if !strings.HasPrefix(line, "{") {
			continue // the gateway's own log lines
		}
		var e connectorgateway.Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		out = append(out, e)
	}
	return out, s.Err()
}

func registerProxyRoutes(ctx *godog.ScenarioContext, dry bool) {
	p := &proxyRoutesProof{dry: dry}
	ctx.Step(`^an Ingress or Gateway API resource declaring an attested-TLS-protected route$`, p.applied)
	ctx.Step(`^the resource is applied and a peer connector initiates an attested connection$`, p.connected)
	ctx.Step(`^the reverse proxy accepts the attested upstream connection and routes it to the configured in-mesh backend AND a route whose peer cannot be attested receives no application traffic\.$`, p.routed)
}
