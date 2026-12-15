// Command log-redact runs a third-party program whose logs would carry credentials, and passes its
// stdout and stderr on line by line with every line that holds a JWS (a credential, a presentation
// or a key-binding JWT: its protected header), as it is or base64-encoded again (up to twice),
// replaced by a fixed notice; after such a line that is not the program's own, the lines after it
// are dropped up to the next line of the program's own (a record of its zap log, one JSON object a
// line, or a line of Go's log or runtime): what was printed over several lines goes whole. It is for
// the OCM W-Stack signer 2.3.9, whose presentation and credential verification print each
// presentation or credential they verify to stderr; the signer's image has no shell, so the wallet
// chart copies this binary into the pod first.
//
//	log-redact install PATH      copy this binary to PATH (an emptyDir the program's container mounts),
//	                             replacing what is there, so that an init container may run again
//	log-redact run -- PROGRAM [ARG...]
//	                             run PROGRAM with its output redacted; SIGTERM and SIGINT are passed on,
//	                             and its exit status is this command's (128+N when signal N ended it)
//
// Exit status: install 0 done, 1 failed; run the program's, or 127 when it could not be started;
// 2 usage.
package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
)

const usage = `usage:
  log-redact install PATH
  log-redact run -- PROGRAM [ARG...]
`

// Notice replaces a redacted line.
const Notice = "[log-redact: a line carrying a JWS was removed]"

// b64run is a run of the base64url alphabet: a JWS's protected header lies within one, between dots,
// quotes or any other character, and may be glued to what comes before or after it (`vp_eyJ…`, a
// JSON `\n` or `\u003e` before it).
var b64run = regexp.MustCompile(`[A-Za-z0-9_-]{8,}`)

// encoded is a run that may be a JWS base64-encoded again (standard or URL alphabet), as a JSON body
// carrying the presentation as bytes prints it.
var encoded = regexp.MustCompile(`[A-Za-z0-9+/_-]{16,}={0,2}`)

// holdsJWS says whether b holds a JWS protected header (base64url of a JSON object with a JOSE member):
// a compact JWS whole or cut short, or the "protected" member of one in JSON. Or such a header
// base64-encoded again, up to depth times, from any of the four alignments of a run.
func holdsJWS(b []byte, depth int) bool {
	for _, r := range b64run.FindAll(b, -1) {
		if holdsHeader(r) {
			return true
		}
	}
	if depth == 0 {
		return false
	}
	for _, r := range encoded.FindAll(b, -1) {
		for shift := 0; shift < 4; shift++ {
			if holdsJWS(decode(r[shift:]), depth-1) {
				return true
			}
		}
	}
	return false
}

// The members a JWS protected header has: "alg" always, and these beside it.
var joseNames = []string{"alg", "typ", "kid", "cty", "jwk", "x5c", "crit"}

// maxNameToken is the longest JSON string that can read as a JOSE member name: "crit" with each
// letter written as a \u escape, between its quotes.
const maxNameToken = 2 + 4*6

// joseName reads the JSON string at the start of b (b[0] is its opening quote) and says whether it is
// a JOSE member name, written plainly ("alg"), with escapes ("\u0061lg") or in another case ("ALG",
// "\u212Aid"): a JSON reader takes the escaped name for the name itself, and Go's matches member
// names to fields without regard to case. It also returns the string's length.
func joseName(b []byte) (int, bool) {
	end := -1
	for j := 1; j < len(b) && j < maxNameToken; j++ {
		if b[j] == '\\' {
			j++
			continue
		}
		if b[j] == '"' {
			end = j
			break
		}
	}
	if end < 0 {
		return 0, false
	}
	var name string
	if bytes.IndexByte(b[1:end], '\\') < 0 {
		name = string(b[1:end])
	} else if json.Unmarshal(b[:end+1], &name) != nil {
		return 0, false
	}
	for _, jose := range joseNames {
		if strings.EqualFold(name, jose) {
			return end + 1, true
		}
	}
	return 0, false
}

// holdsHeader says whether a run holds a protected header, wherever it starts: the run is decoded
// from each of its four alignments, so that a header glued to what comes before it decodes too.
func holdsHeader(r []byte) bool {
	for shift := 0; shift < 4 && shift < len(r); shift++ {
		s := r[shift:]
		if len(s)%4 == 1 {
			s = s[:len(s)-1]
		}
		decoded, err := base64.RawURLEncoding.DecodeString(string(s))
		if err == nil && headerIn(decoded) {
			return true
		}
	}
	return false
}

// headerIn says whether b holds a JOSE member of a JSON object: a JSON string that reads as a JOSE
// member name, plainly or with escapes, followed by its colon, after a {. The object around it is
// not read: a header cut short (a header on the first line of base64 wrapped over several),
// however long (x5c chains), however deep, or not valid JSON after the name, still counts. Each "
// is tried as a string's start, so that no misreading of what comes before a name hides it. One
// pass over b.
func headerIn(b []byte) bool {
	first := bytes.IndexByte(b, '{')
	if first < 0 {
		return false
	}
	for from := first + 1; ; {
		i := bytes.IndexByte(b[from:], '"')
		if i < 0 {
			return false
		}
		at := from + i
		from = at + 1
		n, ok := joseName(b[at:])
		if !ok {
			continue
		}
		rest := bytes.TrimLeft(b[at+n:], " \t\r\n")
		if len(rest) > 0 && rest[0] == ':' {
			return true
		}
	}
}

// decode reads run in either base64 alphabet, or both mixed, padded or not, up to its last whole
// character: a run cut short in a log line is read as far as it goes.
func decode(r []byte) []byte {
	s := strings.NewReplacer("-", "+", "_", "/").Replace(string(bytes.TrimRight(r, "=")))
	if len(s)%4 == 1 {
		s = s[:len(s)-1]
	}
	decoded, err := base64.RawStdEncoding.DecodeString(s)
	if err != nil {
		return nil
	}
	return decoded
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	switch {
	case len(args) == 2 && args[0] == "install":
		if err := install(args[1]); err != nil {
			_, _ = fmt.Fprintf(stderr, "log-redact: %v\n", err)
			return 1
		}
		return 0
	case len(args) >= 3 && args[0] == "run" && args[1] == "--":
		return runProgram(args[2], args[3:], stdout, stderr)
	}
	_, _ = fmt.Fprint(stderr, usage)
	return 2
}

// install copies this binary to a new file beside dest and renames it over dest: a dest left by an
// earlier run (read-only, mode 0555) is replaced, and a failed copy never leaves a partial dest.
func install(dest string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	in, err := os.Open(self)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.CreateTemp(filepath.Dir(dest), ".log-redact-*")
	if err != nil {
		return err
	}
	tmp := out.Name()
	_, err = io.Copy(out, in)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp, 0o555)
	}
	if err == nil {
		err = os.Rename(tmp, dest)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

// runProgram starts program with its stdout and stderr through Redact, passes SIGTERM and SIGINT
// on, and returns its exit status: 128+N when signal N ended it, 127 when it could not be started.
func runProgram(program string, args []string, stdout, stderr io.Writer) int {
	// Caught before the start, so that a signal in between is passed on rather than ending this
	// process (PID 1 in the container) without the program's own shutdown.
	signals := make(chan os.Signal, 2)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(signals)
	cmd := exec.Command(program, args...)
	cmd.Stdin = os.Stdin
	outR, outW := io.Pipe()
	errR, errW := io.Pipe()
	cmd.Stdout, cmd.Stderr = outW, errW
	if err := cmd.Start(); err != nil {
		_, _ = fmt.Fprintf(stderr, "log-redact: %s not started: %v\n", program, err)
		return 127
	}
	var wg sync.WaitGroup
	for _, p := range []struct {
		r *io.PipeReader
		w io.Writer
	}{{outR, stdout}, {errR, stderr}} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = Redact(p.r, p.w)
			_, _ = io.Copy(io.Discard, p.r) // never block the program on a failed writer
		}()
	}
	go func() {
		for s := range signals {
			_ = cmd.Process.Signal(s)
		}
	}()
	err := cmd.Wait()
	_ = outW.Close()
	_ = errW.Close()
	wg.Wait()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &exit) && exit.ExitCode() >= 0:
		return exit.ExitCode()
	case errors.As(err, &exit):
		if ws, ok := exit.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal())
		}
	}
	return 1
}

// goLine is the start of a line Go itself writes for the program: its standard log (net/http's
// "http: panic serving", the date and time first, microseconds or not), zap's own errors (a time as
// time.Time prints it first), and the runtime's: a panic, a fatal error, a fault or a signal, and
// the goroutine stacks after them.
var goLine = regexp.MustCompile(`^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}(\.\d+)? |` +
	`\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(\.\d+)? [+-]\d{4} |` +
	`panic: |fatal error: |runtime: |unexpected fault address |SIG[A-Z0-9]+: |\[signal |goroutine \d+ \[)`)

// record says whether line starts something of the program's own, not the rest of a printout: a
// record of its log (zap's production encoder writes each as one JSON object on one line, starting
// with its level, {"level":...}, newlines in values escaped), or a line of Go's (goLine).
func record(line []byte) bool {
	line = bytes.TrimRight(line, "\r\n")
	return (bytes.HasPrefix(line, []byte(`{"level":`)) && json.Valid(line)) || goLine.Match(line)
}

// Redact copies r to w line by line, replacing each line that holds a compact JWS with Notice. A
// line that holds one and is not the program's own (record: the credential or presentation its
// println prints) may be the first of several, if what was printed holds newlines: the lines after
// it are dropped too, up to the next line of the program's own, which ends it; lines before it are
// not. Each line that holds a JWS gets its Notice. A last line without a newline is judged and
// written too.
func Redact(r io.Reader, w io.Writer) error {
	br := bufio.NewReaderSize(r, 64<<10)
	dropping := false // in a printout that held a JWS, up to the next line of the program's own
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			nl := ""
			if line[len(line)-1] == '\n' {
				nl = "\n"
			}
			rec := record(line)
			var out []byte
			switch {
			case holdsJWS(line, 2):
				out = []byte(Notice + nl)
				dropping = !rec
			case dropping && !rec:
				// The rest of the printout: dropped.
			default:
				dropping = false
				out = line
			}
			if len(out) > 0 {
				if _, werr := w.Write(out); werr != nil {
					return werr
				}
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}
