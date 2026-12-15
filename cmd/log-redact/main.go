// Command log-redact runs a third-party program whose logs would carry credentials, and passes its
// stdout and stderr on line by line with every line that holds a compact JWS (a credential, a
// presentation or a key-binding JWT), as it is or in standard base64, replaced by a fixed notice. It is for the OCM W-Stack signer
// 2.3.9, whose presentation verification prints each presentation it verifies to stderr; the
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
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"sync"
	"syscall"
)

const usage = `usage:
  log-redact install PATH
  log-redact run -- PROGRAM [ARG...]
`

// Notice replaces a redacted line.
const Notice = "[log-redact: a line carrying a JWS was removed]"

// jws is a compact JWS whose protected header is a JSON object ("eyJ" is the base64url of `{"`), the
// shape of every SD-JWT issuer JWT, key-binding JWT and status list.
// The same in standard base64 ("ZXlK" is `eyJ` encoded again), as a JSON request body carrying the
// presentation as bytes would print it.
var jws = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*|ZXlK[A-Za-z0-9+/]{16,}`)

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
			if jws.Match(line) {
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
