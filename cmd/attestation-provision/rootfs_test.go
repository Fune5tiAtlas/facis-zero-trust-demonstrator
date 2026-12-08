package main

import (
	"archive/tar"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// rootfs needs its two flags, never applies into a directory that exists, and refuses an archive
// that does not hold the image with exit status 2. The measurement itself is tested in
// internal/atls/provision.
func TestRootfsArguments(t *testing.T) {
	dir := t.TempDir()
	archive := filepath.Join(dir, "image.tar")
	f, err := os.Create(archive)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(f)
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
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	digest := "sha256:" + strings.Repeat("ab", 32)

	if err := rootfs([]string{"--image-archive", archive}); exitCode(err) != 1 {
		t.Errorf("without --digest: %v", err)
	}
	if err := rootfs([]string{"--image-archive", archive, "--digest", digest, "--dir", dir}); exitCode(err) != 1 || !strings.Contains(err.Error(), "must not exist") {
		t.Errorf("with an existing --dir: %v", err)
	}
	if _, err := os.Stat(archive); err != nil {
		t.Errorf("an existing --dir was touched: %v", err)
	}
	if err := rootfs([]string{"--image-archive", archive, "--digest", digest}); exitCode(err) != 2 {
		t.Errorf("an archive without the image: exit %d (%v), want 2", exitCode(err), err)
	}
}
