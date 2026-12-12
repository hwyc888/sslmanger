//go:build linux

package backup

import "golang.org/x/sys/unix"

// Publish only if the destination is still absent.
func publishDataDirectory(source, target string) error {
	return unix.Renameat2(unix.AT_FDCWD, source, unix.AT_FDCWD, target, unix.RENAME_NOREPLACE)
}
