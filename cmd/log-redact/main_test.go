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
		presentation,
		`{"level":"error","msg":"verify","token":"` + strings.Split(presentation, "~")[0] + `"}`,
		"a status list eyJ0eXAiOiJzdGF0dXNsaXN0K2p3dCJ9.eyJzdGF0dXNfbGlzdCI6e319.c2ln in a sentence",
		"base64 that is no JWS: eyJ0eXAi and dotted.words.here",
		`{"presentation":"` + base64.StdEncoding.EncodeToString([]byte(presentation)) + `"}`,
		"last line, no newline " + presentation,
	}, "\n")
	var out bytes.Buffer
	if err := Redact(strings.NewReader(in), &out); err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{
		`{"level":"info","msg":"signer service started"}`,
		Notice, Notice, Notice,
		"base64 that is no JWS: eyJ0eXAi and dotted.words.here",
		Notice, Notice,
	}, "\n")
	if out.String() != want {
		t.Fatalf("got\n%s\nwant\n%s", out.String(), want)
	}
	if strings.Contains(out.String(), "eyJhbGci") {
		t.Fatal("a JWS got through")
	}
}

func TestRedactLongLine(t *testing.T) {
	long := strings.Repeat("a", 200<<10) + " " + presentation + "\n"
	var out bytes.Buffer
	if err := Redact(strings.NewReader(long+"next\n"), &out); err != nil {
		t.Fatal(err)
	}
	if out.String() != Notice+"\nnext\n" {
		t.Fatalf("long line: %q", out.String()[:80])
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
	cmd := exec.Command(bin, "run", "--", "sh", "-c", `echo ok; echo "`+presentation+`"; echo "`+presentation+`" >&2; echo fine >&2; exit 3`)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 3 {
		t.Fatalf("exit: %v", err)
	}
	if stdout.String() != "ok\n"+Notice+"\n" || stderr.String() != Notice+"\nfine\n" {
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
