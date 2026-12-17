package bdd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProxyRoutesDecider(t *testing.T) {
	verdict := ""
	for _, c := range proxyRoutesChecks {
		verdict += "PASS  " + c + ": ok\n"
	}
	gateway := `{"role":"ingress","decision":"route_removed","reason":"no_route","route":{"namespace":"ztd-data"}}
time="x" level=info msg="Server-side aTLS connection complete"
{"role":"ingress","decision":"route_applied","reason":"ingress_resource","route":{"name":"route","namespace":"ztd-data","generation":1,"target":"echo-a.ztd-data.svc.cluster.local.:8080"}}
{"role":"ingress","decision":"established","reason":"mutual_attestation","peer":"spiffe://a/gateway","tlsVersion":772}
{"role":"ingress","decision":"route_applied","reason":"ingress_resource","route":{"name":"route","namespace":"ztd-data","generation":2,"target":"echo-b.ztd-data.svc.cluster.local.:8080"}}
`
	refusals := `{"role":"ingress","decision":"refused","reason":"atls: peer not attested"}
{"role":"ingress","decision":"refused","reason":"atls: peer certificate identity rejected"}
`
	decide := func(v, g, r string) error {
		dir := t.TempDir()
		for name, body := range map[string]string{"verdict.txt": v, "gateway-ingress.jsonl": g, "refusal-decisions.jsonl": r} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return decideProxyRoutes(dir)
	}
	if err := decide(verdict, gateway, refusals); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string][3]string{
		"a failed check":              {verdict + "FAIL  mesh: x\n", gateway, refusals},
		"a missing check":             {strings.Replace(verdict, "PASS  refusal:", "", 1), gateway, refusals},
		"no retarget":                 {verdict, strings.Replace(gateway, "echo-b", "echo-a", 1), refusals},
		"no attested peer":            {verdict, strings.Replace(gateway, `"tlsVersion":772`, `"tlsVersion":771`, 1), refusals},
		"no removal":                  {verdict, strings.Replace(gateway, "route_removed", "x", 1), refusals},
		"no unattested peer":          {verdict, gateway, strings.Replace(refusals, "peer not attested", "x", 1)},
		"established in refusal step": {verdict, gateway, refusals + `{"role":"ingress","decision":"established"}` + "\n"},
	} {
		if err := decide(c[0], c[1], c[2]); err == nil {
			t.Fatalf("accepted %s", name)
		}
	}
}
