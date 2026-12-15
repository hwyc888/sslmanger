//go:build linux

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadEnrollmentToken(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "token")
	if err := os.WriteFile(path, []byte("  one-time-token\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := readEnrollmentToken(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != "one-time-token" {
		t.Fatalf("readEnrollmentToken()=%q, want one-time-token", got)
	}
}

func TestReadEnrollmentTokenRejectsInsecureFiles(t *testing.T) {
	dir := t.TempDir()
	tests := []struct {
		name string
		path string
	}{
		{name: "world readable", path: filepath.Join(dir, "world-readable")},
		{name: "empty", path: filepath.Join(dir, "empty")},
		{name: "directory", path: dir},
		{name: "missing", path: filepath.Join(dir, "missing")},
	}
	if err := os.WriteFile(tests[0].path, []byte("secret"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tests[1].path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := readEnrollmentToken(test.path); err == nil {
				t.Fatal("readEnrollmentToken() unexpectedly accepted an insecure token file")
			}
		})
	}

	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "token-link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readEnrollmentToken(link); err == nil {
		t.Fatal("readEnrollmentToken() unexpectedly accepted a symbolic link")
	}
}
