package storage

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func (s *Store) BackupTo(path string) error {
	if path == "" {
		return fmt.Errorf("backup path is required")
	}
	if strings.IndexByte(path, 0) >= 0 {
		return fmt.Errorf("backup path contains a NUL byte")
	}
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("backup destination already exists")
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	quotedPath := strings.ReplaceAll(path, "'", "''")
	if _, err := s.db.Exec("VACUUM INTO '" + quotedPath + "'"); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("create SQLite snapshot: %w", err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("protect SQLite snapshot: %w", err)
	}
	return nil
}

func (s *Store) IntegrityCheck() error {
	var result string
	if err := s.db.QueryRow("PRAGMA integrity_check").Scan(&result); err != nil {
		return err
	}
	if result != "ok" {
		return fmt.Errorf("SQLite integrity check failed: %s", result)
	}
	return nil
}
