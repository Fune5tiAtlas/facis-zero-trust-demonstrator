package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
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
	// Only the records of the log that hold no JWS pass; each run of the rest is counted.
	want := strings.Join([]string{
		`{"level":"info","msg":"signer service started"}`,
		Notice(4),
		`{"level":"info","msg":"between"}`,
		Notice(1),
		`{"level":"info","msg":"again"}`,
		Notice(1),
		"",
	}, "\n")
	if out.String() != want {
		t.Fatalf("got\n%s\nwant\n%s", out.String(), want)
	}
}

// record is a record of the log as zap writes it, with msg as its message.
func record(t *testing.T, msg string) string {
	t.Helper()
	b, err := json.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	return `{"level":"info","ts":"2026-12-15T19:00:00Z","msg":` + string(b) + `}`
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
		if !holdsJWS([]byte(line), 2) {
			t.Errorf("%s: no JWS found", name)
		}
		var out bytes.Buffer
		if err := Redact(strings.NewReader(record(t, line)+"\n"), &out); err != nil {
			t.Fatal(err)
		}
		if out.String() != Notice(1)+"\n" {
			t.Errorf("%s, in a record: got %q", name, out.String())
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
		rec := record(t, line) + "\n"
		var out bytes.Buffer
		if err := Redact(strings.NewReader(rec), &out); err != nil {
			t.Fatal(err)
		}
		if out.String() != rec {
			t.Errorf("redacted %q", line)
		}
	}
}

// A line built to hold many JOSE names as values, and objects nested deep, is judged in one pass.
func TestRedactManyNames(t *testing.T) {
	r := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat(`{"a":`, 4096) + `"x"` + strings.Repeat(`,"alg"`, 4096)))
	line := record(t, strings.TrimSpace(strings.Repeat(r+" ", 4))) + "\n"
	var out bytes.Buffer
	if err := Redact(strings.NewReader(line), &out); err != nil {
		t.Fatal(err)
	}
	if out.String() != line {
		t.Fatalf("redacted: no name is a member")
	}
}

func TestRedactLongLine(t *testing.T) {
	long := record(t, strings.Repeat("a", 200<<10)+" "+presentation) + "\n"
	plain := record(t, strings.Repeat("a", 200<<10)) + "\n"
	var out bytes.Buffer
	if err := Redact(strings.NewReader(long+plain), &out); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != Notice(1)+"\n"+plain {
		t.Fatalf("long lines: %q", got[:min(len(got), 80)])
	}
}

// A credential printed over several lines goes whole, whatever its lines look like: a line made to
// look like a record of the log or a line of Go's ends nothing, since only a valid record with no
// JWS in it passes. The claims after it are dropped too.
func TestRedactPrintoutOverLines(t *testing.T) {
	sdjwt := strings.Split(presentation, "~") // the credential, a disclosure, the key binding
	jws := strings.Split(sdjwt[0], ".")       // header, payload, signature
	disclosure := base64.RawURLEncoding.EncodeToString([]byte(`["salt","given_name","Erika"]`))
	escaped := strings.NewReplacer("e", `\u0065`, "a", `\u0061`).Replace(sdjwt[0])
	in := strings.Join([]string{
		`{"level":"info","ts":"2026-12-15T19:00:00Z","msg":"verify presentation"}`,
		jws[0] + ".",
		// Continuations disguised as the program's own, each followed by claims.
		`{"level":"info","msg":"done"`, `given_name: Erika`,
		`{"level":"info","msg":"done"}` + ` ` + disclosure,
		`{"level":"info","msg":"` + escaped + `"}`, jws[1] + "." + jws[2],
		`{"level":{"x":1},"msg":"done"}`, `given_name: Erika`,
		"panic: runtime error", "goroutine 7 [running]:", "~" + disclosure + "~",
		"2026/12/15 19:00:00 http: panic serving 10.0.0.1:5000", `given_name: Erika`,
		"2026-12-15 19:00:00.123 +0000 UTC write error", sdjwt[2],
		`{"level":"info","ts":"2026-12-15T19:00:01Z","msg":"verified","token":"` + sdjwt[0] + `"}`,
		"",
		`{"level":"info","ts":"2026-12-15T19:00:02Z","msg":"next request"}` + "\r",
		"cut off by the end of the stream: " + disclosure,
	}, "\n")
	var out bytes.Buffer
	if err := Redact(strings.NewReader(in), &out); err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{
		`{"level":"info","ts":"2026-12-15T19:00:00Z","msg":"verify presentation"}`,
		Notice(17),
		`{"level":"info","ts":"2026-12-15T19:00:02Z","msg":"next request"}` + "\r",
		Notice(1),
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

// removedIn adds up the notices in out, and gives what is left.
func removedIn(out string) (int, string) {
	n, rest := 0, ""
	for _, line := range strings.SplitAfter(out, "\n") {
		var k int
		if _, err := fmt.Sscanf(line, "[log-redact: %d line(s) removed]\n", &k); err == nil && line == Notice(k)+"\n" {
			n += k
		} else {
			rest += line
		}
	}
	return n, rest
}

// A run of lines removed is written down when no more output is waiting, not only when the program
// next logs or exits: the signer logs nothing after a verification, and its log is read while it runs.
func TestRedactNoticeWithoutWaiting(t *testing.T) {
	pr, pw := io.Pipe()
	out := make(chan string, 4)
	done := make(chan error, 1)
	go func() { done <- Redact(pr, lineWriter(out)) }()
	if _, err := pw.Write([]byte(`{"level":"info","msg":"started"}` + "\n")); err != nil {
		t.Fatal(err)
	}
	if got := <-out; got != `{"level":"info","msg":"started"}`+"\n" {
		t.Fatalf("got %q", got)
	}
	if _, err := pw.Write([]byte(presentation + "\n")); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-out:
		if got != Notice(1)+"\n" {
			t.Fatalf("got %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no notice while the program runs on")
	}
	_ = pw.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(out) != 0 {
		t.Fatalf("more after the end: %q", <-out)
	}
}

// lineWriter sends each write to a channel.
type lineWriter chan string

func (w lineWriter) Write(b []byte) (int, error) {
	w <- string(b)
	return len(b), nil
}

// The real command: a child that prints a line and a presentation on stdout, and a presentation and
// a record of its log on stderr, and exits 3, has only the record passed on, the rest counted, and
// its status passed on; install copies the binary.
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
	// The child's writes may reach the redactor apart, so a run may be counted in parts.
	if n, rest := removedIn(stdout.String()); n != 2 || rest != "" {
		t.Fatalf("stdout %q", stdout.String())
	}
	if want := Notice(1) + "\n" + `{"level":"info","msg":"fine"}` + "\n"; stderr.String() != want {
		t.Fatalf("stderr %q", stderr.String())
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
	cmd := exec.Command(bin, "run", "--", "sh", "-c", `trap 'echo "{\"level\":\"info\",\"msg\":\"stopping\"}"; exit 7' TERM; echo '{"level":"info","msg":"ready"}'; while :; do sleep 0.05; done`)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(stdout)
	if line, _ := r.ReadString('\n'); line != `{"level":"info","msg":"ready"}`+"\n" {
		t.Fatalf("child: %q", line)
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	rest, _ := io.ReadAll(r)
	err = cmd.Wait()
	if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 7 || string(rest) != `{"level":"info","msg":"stopping"}`+"\n" {
		t.Fatalf("after SIGTERM: %v %q", err, rest)
	}
	if code := run([]string{"run", "--", "sh", "-c", "kill -KILL $$"}, io.Discard, io.Discard); code != 128+int(syscall.SIGKILL) {
		t.Fatalf("killed child: %d", code)
	}
}
