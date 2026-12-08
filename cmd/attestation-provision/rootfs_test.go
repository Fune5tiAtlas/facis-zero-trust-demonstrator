package main

import (
	"archive/tar"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// noImage is an archive that holds no image: an index.json naming no manifest.
func noImage(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	index := `{"schemaVersion":2,"manifests":[]}`
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "index.json", Mode: 0o444, Size: int64(len(index))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(index)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

var someDigest = "sha256:" + strings.Repeat("ab", 32)

// rootfs needs its two flags and refuses an archive that does not hold the image with exit status
// 2. The measurement itself is tested in internal/atls/provision.
func TestRootfsArguments(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "image.tar")
	if err := os.WriteFile(archive, noImage(t), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := rootfs([]string{"--image-archive", archive}); exitCode(err) != 1 {
		t.Errorf("without --digest: %v", err)
	}
	if err := rootfs([]string{"--image-archive", archive, "--digest", someDigest}); exitCode(err) != 2 {
		t.Errorf("an archive without the image: exit %d (%v), want 2", exitCode(err), err)
	}
}

// A --dir that exists is refused and left as it is, with what it holds.
func TestRootfsExistingDir(t *testing.T) {
	tmp := t.TempDir()
	archive := filepath.Join(tmp, "image.tar")
	if err := os.WriteFile(archive, noImage(t), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(tmp, "theirs")
	kept := filepath.Join(dir, "kept")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kept, []byte("not the command's"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := rootfs([]string{"--image-archive", archive, "--digest", someDigest, "--dir", dir})
	if exitCode(err) != 1 || !strings.Contains(err.Error(), "must not exist") {
		t.Errorf("with an existing --dir: %v", err)
	}
	if _, err := os.Stat(kept); err != nil {
		t.Errorf("an existing --dir was touched: %v", err)
	}
}

// The command creates --dir, 0700, before it reads the archive, so no directory another process
// makes at that path while the archive is read can be the one it removes; it removes its own.
// The archive is a named pipe: when the command opens it, --dir must already be there.
func TestRootfsDirCreatedBeforeReading(t *testing.T) {
	tmp := t.TempDir()
	archive := filepath.Join(tmp, "image.pipe")
	if err := syscall.Mkfifo(archive, 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(tmp, "dir")
	done := make(chan error, 1)
	go func() { done <- rootfs([]string{"--image-archive", archive, "--digest", someDigest, "--dir", dir}) }()

	var w *os.File
	for deadline := time.Now().Add(10 * time.Second); w == nil; {
		f, err := os.OpenFile(archive, os.O_WRONLY|syscall.O_NONBLOCK, 0)
		switch {
		case err == nil:
			w = f
		case !errors.Is(err, syscall.ENXIO): // ENXIO: the command has not opened it yet
			t.Fatal(err)
		case time.Now().After(deadline):
			t.Fatal("the command never opened the archive")
		default:
			select {
			case err := <-done:
				t.Fatalf("the command ended before reading the archive: %v", err)
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	if fi, err := os.Lstat(dir); err != nil || fi.Mode() != os.ModeDir|0o700 {
		t.Errorf("when the archive is read, --dir is %v (%v), want a drwx------ the command made", fi, err)
	}
	if _, err := w.Write(noImage(t)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; exitCode(err) != 2 {
		t.Errorf("an archive without the image: exit %d (%v), want 2", exitCode(err), err)
	}
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the command left its --dir: %v", err)
	}
}
