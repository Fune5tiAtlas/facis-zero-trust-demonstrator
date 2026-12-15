package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

const presentation = "eyJhbGciOiJFUzI1NiIsInR5cCI6ImRjK3NkLWp3dCJ9.eyJpc3MiOiJodHRwczovL2kifQ.c2lnbmF0dXJl~WyJzYWx0Iiwicm9sZSIsInAiXQ~eyJhbGciOiJFUzI1NiJ9.eyJub25jZSI6Im4ifQ.c2ln"

func TestRedact(t *testing.T) {
	in := strings.Join([]string{
		`{"level":"info","msg":"signer service started"}`,
		"base64 that is no JWS: eyJ0eXAi and dotted.words.here",
		presentation,
		`{"level":"error","msg":"verify","token":"` + strings.Split(presentation, "~")[0] + `"}`,
		`{"presentation":"` + base64.StdEncoding.EncodeToString([]byte(presentation)) + `"}`,
		`{"level":"info","msg":"between"}`,
		"a status list eyJ0eXAiOiJzdGF0dXNsaXN0K2p3dCJ9.eyJzdGF0dXNfbGlzdCI6e319.c2ln in a sentence",
		`{"level":"info","msg":"again"}`,
		"last line, no newline " + presentation,
	}, "\n")
	var out bytes.Buffer
	if err := Redact(strings.NewReader(in), &out); err != nil {
		t.Fatal(err)
	}
	// Each case after a record of the log, so that none is taken for the rest of the one before.
	want := strings.Join([]string{
		`{"level":"info","msg":"signer service started"}`,
		"base64 that is no JWS: eyJ0eXAi and dotted.words.here",
		Notice, Notice, Notice,
		`{"level":"info","msg":"between"}`,
		Notice,
		`{"level":"info","msg":"again"}`,
		Notice,
	}, "\n")
	if out.String() != want {
		t.Fatalf("got\n%s\nwant\n%s", out.String(), want)
	}
	if strings.Contains(out.String(), "eyJhbGci") {
		t.Fatal("a JWS got through")
	}
}

// A protected header is any JSON object: one that does not start with `{"` has no "eyJ" prefix.
func TestRedactAnyHeader(t *testing.T) {
	b64 := base64.RawURLEncoding.EncodeToString
	payload := b64([]byte(`{"nonce":"n"}`))
	jwsWith := func(header string) string { return b64([]byte(header)) + "." + payload + ".c2ln" }
	cut := func(s string) string { return s[:len(s)-7] }
	for name, line := range map[string]string{
		"space before the object":                   jwsWith(` {"alg":"ES256"}`),
		"newline before the object":                 jwsWith("\n{\"alg\":\"ES256\"}"),
		"space after the brace":                     jwsWith(`{ "alg": "ES256" }`),
		"after other dotted words":                  "id.v2." + jwsWith(`{"alg":"ES256"}`),
		"no signature (alg none)":                   b64([]byte(`{"alg":"none"}`)) + "." + payload + ".",
		"base64url again":                           `{"vp":"` + b64([]byte(jwsWith(` {"alg":"ES256"}`))) + `"}`,
		"base64 twice":                              base64.StdEncoding.EncodeToString([]byte(base64.StdEncoding.EncodeToString([]byte(jwsWith(`{"alg":"ES256"}`))))),
		"base64 cut short":                          "vp=" + cut(base64.StdEncoding.EncodeToString([]byte(jwsWith(`{"alg":"ES256"}`)+"~"+payload))),
		"after a JSON-escaped newline":              `{"msg":"presentation:\n` + jwsWith(`{"alg":"ES256"}`) + `~"}`,
		"after a JSON-escaped >":                    `{"msg":"\u003e` + jwsWith(`{"alg":"ES256"}`) + `"}`,
		"glued to a word":                           "vp_" + jwsWith(`{"alg":"ES256"}`),
		"cut short in its payload":                  jwsWith(`{"alg":"ES256"}`)[:30],
		"JSON serialization":                        `{"protected":"` + b64([]byte(`{"alg":"ES256"}`)) + `","payload":"` + payload + `","signature":"c2ln"}`,
		"a header alone":                            "a header alone: " + b64([]byte(`{"alg":"ES256"}`)) + " and no payload",
		"wrapped base64, first line":                base64.StdEncoding.EncodeToString([]byte(jwsWith(` {"alg":"ES256","kid":"k1"}`)))[:76],
		"wrapped base64, first line, a long header": base64.StdEncoding.EncodeToString([]byte(jwsWith(`{"alg":"ES256","typ":"vc+sd-jwt","kid":"did:web:issuer.example.com#key-1"}`)))[:76],
		"base64 glued to a word":                    "vp_" + base64.StdEncoding.EncodeToString([]byte("x"+jwsWith(`{"alg":"ES256"}`))),
		// A JSON reader takes an escaped member name for the name itself.
		"an escaped member name":                 jwsWith(`{"\u0061lg":"ES256"}`),
		"an escaped member name, upper-case hex": jwsWith(`{"al\u0067":"ES256"}`),
		"every name escaped, no alg":             jwsWith(`{"\u0063\u0072\u0069\u0074":["b64"],"\u006b\u0069\u0064":"k1"}`),
		"an escaped name, base64 twice":          base64.StdEncoding.EncodeToString([]byte(base64.StdEncoding.EncodeToString([]byte(jwsWith(`{"\u0061\u006C\u0067":"ES256"}`))))),
		"an escaped name, cut short":             base64.StdEncoding.EncodeToString([]byte(jwsWith(` {"\u0061lg":"ES256","kid":"did:web:issuer.example.com#key-1"}`)))[:76],
		"a space before the colon, cut short":    base64.StdEncoding.EncodeToString([]byte(jwsWith(` {"alg" : "ES256","kid":"did:web:issuer.example.com#key-1"}`)))[:76],
		// Not read as an object: past any length, depth or strictness.
		"alg past 64 KiB of x5c":         jwsWith(`{"x5c":["` + strings.Repeat("A", 70<<10) + `"],"alg":"ES256"}`),
		"alg after eight { in a string":  jwsWith(`{"x":"{{{{{{{{","alg":"ES256"}`),
		"alg after eight objects":        jwsWith(`{"a":{},"b":{},"c":{},"d":{},"e":{},"f":{},"g":{},"h":{},"alg":"ES256"}`),
		"a trailing comma":               jwsWith(`{"alg":"ES256",}`),
		"a value no strict reader takes": jwsWith(`{"alg":"ES256","kid":x}`),
		"kid cut short, no alg":          base64.StdEncoding.EncodeToString([]byte(jwsWith(` {"kid":"did:web:issuer.example.com#key-1","alg":"ES256"}`)))[:76],
		"a name in upper case":           jwsWith(`{"ALG":"ES256"}`),
		"a name with the Kelvin sign":    jwsWith(`{"\u212Aid":"k1","x":"y"}`),
	} {
		var out bytes.Buffer
		if err := Redact(strings.NewReader(line+"\n"), &out); err != nil {
			t.Fatal(err)
		}
		if out.String() != Notice+"\n" {
			t.Errorf("%s: got %q", name, out.String())
		}
	}
	for _, line := range []string{
		"version 2.3.9.1 of a.b.c",
		"base64 of no JWS: " + base64.StdEncoding.EncodeToString([]byte("a plain sentence, with.dots.in.it")),
		"no JOSE member: " + b64([]byte(`{"nonce":"n"}`)) + "." + payload + ".c2ln",
		"an empty object: connect e30.example.com ok",
		"not an object: " + b64([]byte(`["alg"]`)) + "." + payload + ".c2ln",
		"an escaped name that is no JOSE member: " + b64([]byte(`{"\u0061bc":"x"}`)) + "." + payload + ".c2ln",
		"cut short, alg only as a value: " + base64.StdEncoding.EncodeToString([]byte(jwsWith(` {"nonce":"alg","kid2":"did:web:issuer.example.com#key-1","x":"y"}`)))[:76],
		"a name before any {: " + b64([]byte(`"alg": {"x":1}`)) + "." + payload + ".c2ln",
		"a JOSE name inside a longer one: " + b64([]byte(`{"algo":"x","xkid":"y","a lg":1}`)) + "." + payload + ".c2ln",
	} {
		var out bytes.Buffer
		if err := Redact(strings.NewReader(line+"\n"), &out); err != nil {
			t.Fatal(err)
		}
		if out.String() != line+"\n" {
			t.Errorf("redacted %q", line)
		}
	}
}

// A line built to hold many JOSE names as values, and objects nested deep, is judged in one pass.
func TestRedactManyNames(t *testing.T) {
	r := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat(`{"a":`, 4096) + `"x"` + strings.Repeat(`,"alg"`, 4096)))
	line := strings.TrimSpace(strings.Repeat(r+" ", 4))
	var out bytes.Buffer
	if err := Redact(strings.NewReader(line+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	if out.String() != line+"\n" {
		t.Fatalf("redacted: no name is a member")
	}
}

func TestRedactLongLine(t *testing.T) {
	long := strings.Repeat("a", 200<<10) + " " + presentation + "\n"
	next := `{"level":"info","msg":"next"}` + "\n"
	var out bytes.Buffer
	if err := Redact(strings.NewReader(long+next), &out); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != Notice+"\n"+next {
		t.Fatalf("long line: %q", got[:min(len(got), 80)])
	}
}

// A credential printed over several lines (newlines in what the signer printed) is dropped whole, up
// to the next line of the signer's own: a record of its log, or a line of Go's log or runtime. Each
// line that holds a JWS gets its Notice, so that a printout after a printout is noticed too.
func TestRedactPrintoutOverLines(t *testing.T) {
	sdjwt := strings.Split(presentation, "~") // the credential, a disclosure, the key binding
	jws := strings.Split(sdjwt[0], ".")       // header, payload, signature
	disclosure := base64.RawURLEncoding.EncodeToString([]byte(`["salt","given_name","Erika"]`))
	in := strings.Join([]string{
		`{"level":"info","ts":"2026-12-15T19:00:00Z","msg":"verify presentation"}`,
		jws[0] + ".",
		jws[1] + "." + jws[2],
		"~" + disclosure + "~",
		sdjwt[2],        // the key binding: its own header, in the same printout
		`{"level":"x",`, // starts like a record of the log and is none
		`given_name: Erika`,
		"",
		`{"level"`, // a line that starts like a record and is none
		`{"level":"info","ts":"2026-12-15T19:00:01Z","msg":"verified","token":"` + strings.Split(presentation, "~")[0] + `"}`,
		`{"level":"info","ts":"2026-12-15T19:00:02Z","msg":"next request"}`,
		"plain output after a record",
		jws[0] + ".",
		"cut off by the end of the stream: " + disclosure,
	}, "\n")
	var out bytes.Buffer
	if err := Redact(strings.NewReader(in), &out); err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{
		`{"level":"info","ts":"2026-12-15T19:00:00Z","msg":"verify presentation"}`,
		Notice, // the header
		Notice, // the key binding, in the same printout
		Notice, // the record that holds a JWS
		`{"level":"info","ts":"2026-12-15T19:00:02Z","msg":"next request"}`,
		"plain output after a record",
		Notice,
		"",
	}, "\n")
	if out.String() != want {
		t.Errorf("got\n%s\nwant\n%s", out.String(), want)
	}
	for _, leak := range []string{disclosure, "Erika", jws[1], jws[2]} {
		if strings.Contains(out.String(), leak) {
			t.Errorf("%q got through", leak)
		}
	}
}

// What ends a printout: a record of the log (its line ended by CRLF too), a line of Go's standard
// log (net/http's panic, with microseconds too), of zap's own errors, and of the runtime (a panic,
// a fatal error, a fault, a signal, the goroutine stacks). A printout right after a
// printout gets its own Notice.
func TestRedactPrintoutEnds(t *testing.T) {
	sdjwt := strings.Split(presentation, "~")
	jws := strings.Split(sdjwt[0], ".")
	in := strings.Join([]string{
		jws[0] + ".", jws[1], `{"level":"info","msg":"crlf"}` + "\r",
		jws[0] + ".", jws[1], "2026/12/15 19:00:00 http: panic serving 10.0.0.1:5000: interface conversion",
		"goroutine 7 [running]:",
		jws[0] + ".", jws[1], "panic: runtime error",
		jws[0] + ".", jws[1], "fatal error: all goroutines are asleep",
		jws[0] + ".", jws[1], jws[0] + ".", jws[1], "goroutine 1 [chan receive]:",
		jws[0] + ".", jws[1], "runtime: goroutine stack exceeds 1000000000-byte limit",
		jws[0] + ".", jws[1], "SIGQUIT: quit",
		jws[0] + ".", jws[1], "unexpected fault address 0x0",
		jws[0] + ".", jws[1], "[signal SIGSEGV: segmentation violation code=0x1 addr=0x0 pc=0x0]",
		jws[0] + ".", jws[1], "2026-12-15 19:00:00.123 +0000 UTC write error: broken pipe",
		jws[0] + ".", jws[1], "2026/12/15 19:00:00.123456 a log line with microseconds",
		"not of the signer's own: " + jws[1],
	}, "\n")
	var out bytes.Buffer
	if err := Redact(strings.NewReader(in), &out); err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{
		Notice, `{"level":"info","msg":"crlf"}` + "\r",
		Notice, "2026/12/15 19:00:00 http: panic serving 10.0.0.1:5000: interface conversion",
		"goroutine 7 [running]:",
		Notice, "panic: runtime error",
		Notice, "fatal error: all goroutines are asleep",
		Notice, Notice, "goroutine 1 [chan receive]:",
		Notice, "runtime: goroutine stack exceeds 1000000000-byte limit",
		Notice, "SIGQUIT: quit",
		Notice, "unexpected fault address 0x0",
		Notice, "[signal SIGSEGV: segmentation violation code=0x1 addr=0x0 pc=0x0]",
		Notice, "2026-12-15 19:00:00.123 +0000 UTC write error: broken pipe",
		Notice, "2026/12/15 19:00:00.123456 a log line with microseconds",
		"not of the signer's own: " + jws[1],
	}, "\n")
	if out.String() != want {
		t.Errorf("got\n%s\nwant\n%s", out.String(), want)
	}
}

// The real command: a child that prints a presentation on each stream and exits 3 is redacted on
// both and its status passed on; install copies the binary.
func TestRunAndInstall(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	bin := filepath.Join(t.TempDir(), "log-redact")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	cmd := exec.Command(bin, "run", "--", "sh", "-c", `echo ok; echo "`+presentation+`"; echo "`+presentation+`" >&2; echo '{"level":"info","msg":"fine"}' >&2; exit 3`)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 3 {
		t.Fatalf("exit: %v", err)
	}
	if stdout.String() != "ok\n"+Notice+"\n" || stderr.String() != Notice+"\n"+`{"level":"info","msg":"fine"}`+"\n" {
		t.Fatalf("stdout %q stderr %q", stdout.String(), stderr.String())
	}
	if code := run([]string{"run", "--", "/no/such/program"}, &stdout, &stderr); code != 127 {
		t.Fatalf("missing program: %d", code)
	}
	if code := run([]string{"run", "sh"}, &stdout, &stderr); code != 2 {
		t.Fatalf("usage: %d", code)
	}
	dest := filepath.Join(t.TempDir(), "copy")
	if out, err := exec.Command(bin, "install", dest).CombinedOutput(); err != nil {
		t.Fatalf("install: %v %s", err, out)
	}
	a, _ := os.ReadFile(bin)
	b, _ := os.ReadFile(dest)
	if !bytes.Equal(a, b) {
		t.Fatal("install did not copy the binary")
	}
	if fi, _ := os.Stat(dest); fi.Mode().Perm() != 0o555 {
		t.Fatalf("mode %v", fi.Mode())
	}
	// Again onto the copy it left (an init container run once more on the same emptyDir), and onto
	// a writable file of another mode: replaced, executable, and nothing else left in the directory.
	if out, err := exec.Command(bin, "install", dest).CombinedOutput(); err != nil {
		t.Fatalf("install again: %v %s", err, out)
	}
	other := filepath.Join(filepath.Dir(dest), "other")
	if err := os.WriteFile(other, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(bin, "install", other).CombinedOutput(); err != nil {
		t.Fatalf("install over a file: %v %s", err, out)
	}
	for _, f := range []string{dest, other} {
		if b, _ := os.ReadFile(f); !bytes.Equal(a, b) {
			t.Fatalf("%s is not the binary", f)
		}
		if fi, _ := os.Stat(f); fi.Mode().Perm() != 0o555 {
			t.Fatalf("%s mode %v", f, fi.Mode())
		}
	}
	if entries, _ := os.ReadDir(filepath.Dir(dest)); len(entries) != 2 {
		t.Fatalf("left behind: %v", entries)
	}
}

// SIGTERM reaches the program, which shuts down its own way and whose status is passed on; a program
// a signal ends gives 128 and the signal's number.
func TestRunPassesSignalsOn(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	bin := filepath.Join(t.TempDir(), "log-redact")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	cmd := exec.Command(bin, "run", "--", "sh", "-c", `trap 'echo stopping; exit 7' TERM; echo ready; while :; do sleep 0.05; done`)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(stdout)
	if line, _ := r.ReadString('\n'); line != "ready\n" {
		t.Fatalf("child: %q", line)
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	rest, _ := io.ReadAll(r)
	err = cmd.Wait()
	if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 7 || string(rest) != "stopping\n" {
		t.Fatalf("after SIGTERM: %v %q", err, rest)
	}
	if code := run([]string{"run", "--", "sh", "-c", "kill -KILL $$"}, io.Discard, io.Discard); code != 128+int(syscall.SIGKILL) {
		t.Fatalf("killed child: %d", code)
	}
}
