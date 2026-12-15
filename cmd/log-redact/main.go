// Command log-redact runs a third-party program whose logs would carry credentials, and passes its
// stdout and stderr on line by line with every line that holds a JWS (a credential, a presentation
// or a key-binding JWT: its protected header), as it is or base64-encoded again (up to twice),
// replaced by a fixed notice. It is for the OCM W-Stack signer 2.3.9, whose presentation verification prints each presentation it verifies to stderr; the
// signer's image has no shell, so the wallet chart copies this binary into the pod first.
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
func holdsJWS(b []byte, depth int, sc *scan) bool {
	for _, r := range b64run.FindAll(b, -1) {
		if holdsHeader(r, sc) {
			return true
		}
	}
	if depth == 0 {
		return false
	}
	for _, r := range encoded.FindAll(b, -1) {
		for shift := 0; shift < 4; shift++ {
			if holdsJWS(decode(r[shift:]), depth-1, sc) {
				return true
			}
		}
	}
	return false
}

// The longest protected header read, x5c chains included.
const maxHeader = 64 << 10

// scan is what one line's search has done. Past maxNames JOSE member names, or maxReads objects
// read, the line is taken to hold a header: a line built to hold many cannot hold up the program's
// output while it is judged.
type scan struct{ names, reads int }

const (
	maxNames = 64
	maxReads = 64
)

// The members a JWS protected header has: "alg" always, and these beside it.
var joseNames = [][]byte{[]byte(`"alg"`), []byte(`"typ"`), []byte(`"kid"`), []byte(`"cty"`), []byte(`"jwk"`), []byte(`"x5c"`), []byte(`"crit"`)}

// holdsHeader says whether a run holds a protected header, wherever it starts: the run is decoded
// from each of its four alignments, so that a header glued to what comes before it decodes too.
func holdsHeader(r []byte, sc *scan) bool {
	for shift := 0; shift < 4 && shift < len(r); shift++ {
		s := r[shift:]
		if len(s)%4 == 1 {
			s = s[:len(s)-1]
		}
		decoded, err := base64.RawURLEncoding.DecodeString(string(s))
		if err == nil && headerIn(decoded, sc) {
			return true
		}
	}
	return false
}

// headerIn says whether b holds a JSON object with a JOSE header member: each such member name is
// looked up, and the object around it read (up to maxHeader) from one of the eight { before it. An
// object that is cut short at the end of b, valid so far and with "alg" in it, counts: a header on
// the first line of base64 wrapped over several.
func headerIn(b []byte, sc *scan) bool {
	for _, name := range joseNames {
		for from := 0; ; {
			i := bytes.Index(b[from:], name)
			if i < 0 {
				break
			}
			if sc.names++; sc.names > maxNames {
				return true
			}
			at := from + i
			end := at
			for tries := 0; tries < 8; tries++ {
				open := bytes.LastIndexByte(b[:end], '{')
				if open < 0 {
					break
				}
				if sc.reads++; sc.reads > maxReads {
					return true
				}
				var header map[string]json.RawMessage
				err := json.NewDecoder(bytes.NewReader(b[open:min(len(b), open+maxHeader)])).Decode(&header)
				if (err == nil && isJOSE(header)) || (errors.Is(err, io.ErrUnexpectedEOF) && bytes.Contains(b[open:], []byte(`"alg":`))) {
					return true
				}
				end = open
			}
			from = at + 1
		}
	}
	return false
}

// isJOSE says whether a JSON object has one of the JOSE header's members.
func isJOSE(header map[string]json.RawMessage) bool {
	for _, name := range joseNames {
		if _, ok := header[strings.Trim(string(name), `"`)]; ok {
			return true
		}
	}
	return false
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

// Redact copies r to w line by line, replacing each line that holds a compact JWS with Notice. A
// last line without a newline is judged and written too.
func Redact(r io.Reader, w io.Writer) error {
	br := bufio.NewReaderSize(r, 64<<10)
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			if holdsJWS(line, 2, &scan{}) {
				nl := ""
				if line[len(line)-1] == '\n' {
					nl = "\n"
				}
				line = []byte(Notice + nl)
			}
			if _, werr := w.Write(line); werr != nil {
				return werr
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
