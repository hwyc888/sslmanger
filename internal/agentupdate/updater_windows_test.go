//go:build windows

package agentupdate

import "testing"

func TestRollbackWithoutPendingStateDoesNotRestartService(t *testing.T) {
	if err := rollbackUpdate(t.TempDir()); err != nil {
		t.Fatalf("rollbackUpdate() without pending state returned error: %v", err)
	}
}
