package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestReadPassphraseFileTrimsNewlines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "backup.pass")
	if err := os.WriteFile(path, []byte("correct horse battery staple\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	passphrase, err := readPassphraseFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer zeroBytes(passphrase)
	if !bytes.Equal(passphrase, []byte("correct horse battery staple")) {
		t.Fatalf("passphrase=%q", passphrase)
	}
}

func TestReadPassphraseFileRequiresPrivatePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits are not enforced on Windows")
	}
	path := filepath.Join(t.TempDir(), "backup.pass")
	if err := os.WriteFile(path, []byte("correct horse battery staple"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readPassphraseFile(path); err == nil {
		t.Fatal("expected group/world-readable passphrase file to be rejected")
	}
}

func TestReadPassphraseFileRejectsNonRegularFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation permissions vary on Windows")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("correct horse battery staple"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "passphrase-link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := readPassphraseFile(link); err == nil {
		t.Fatal("expected symlink passphrase file to be rejected")
	}
}
