//go:build windows && installer_acceptance

package main

import (
	"path/filepath"
	"reflect"
	"testing"
)

func TestParseAcceptanceInstallRoots(t *testing.T) {
	root := filepath.Join(t.TempDir(), "acceptance-root")
	programFiles, programData, args, err := parseAcceptanceInstallRoots([]string{
		"--acceptance-root", root, "--purge-data",
	})
	if err != nil {
		t.Fatal(err)
	}
	absoluteRoot, err := filepath.Abs(root)
	if err != nil {
		t.Fatal(err)
	}
	if programFiles != filepath.Join(absoluteRoot, "ProgramFiles") {
		t.Fatalf("ProgramFiles override = %q", programFiles)
	}
	if programData != filepath.Join(absoluteRoot, "ProgramData") {
		t.Fatalf("ProgramData override = %q", programData)
	}
	if !reflect.DeepEqual(args, []string{"--purge-data"}) {
		t.Fatalf("remaining args = %#v", args)
	}
}

func TestParseAcceptanceInstallRootsRejectsDuplicateFlag(t *testing.T) {
	_, _, _, err := parseAcceptanceInstallRoots([]string{
		"--acceptance-root", t.TempDir(), "--acceptance-root", t.TempDir(),
	})
	if err == nil {
		t.Fatal("expected duplicate acceptance root to be rejected")
	}
}
