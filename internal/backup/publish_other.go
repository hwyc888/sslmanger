//go:build !linux && !windows

package backup

import "os"

// Other platforms are not release targets. Require a private destination
// parent and recheck the destination before renaming.
func publishDataDirectory(source, target string) error {
	if err := ensureNewPath(target); err != nil {
		return err
	}
	return os.Rename(source, target)
}
