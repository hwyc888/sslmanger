package backup

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPublishDataDirectoryRefusesExistingEmptyDirectory(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "source")
	target := filepath.Join(dir, "target")
	for _, path := range []string{source, target} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(source, "marker"), []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := publishDataDirectory(source, target); err == nil {
		t.Fatal("publication replaced an existing empty directory")
	}
	if _, err := os.Stat(filepath.Join(source, "marker")); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(target)
	if err != nil || len(entries) != 0 {
		t.Fatal("existing destination changed")
	}
}
