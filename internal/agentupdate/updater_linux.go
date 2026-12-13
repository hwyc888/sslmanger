//go:build linux

package agentupdate

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

func Run(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: sslguard-agent-updater prepare|stage|confirm")
	}
	dataDir, err := updaterDataDir()
	if err != nil {
		return err
	}
	switch args[0] {
	case "prepare":
		return prepareStartup(dataDir)
	case "stage":
		return stageUpdate(dataDir)
	case "confirm":
		return confirmUpdate(dataDir)
	default:
		return errors.New("unsupported Agent updater command")
	}
}

func launchHelper(dataDir string) error {
	return exec.Command(helperPath(dataDir), "stage").Run()
}

func runHelper(dataDir, command string) error {
	return exec.Command(helperPath(dataDir), command).Run()
}

func helperPath(dataDir string) string {
	return filepath.Join(dataDir, "bin", "sslguard-agent-updater")
}

func updaterDataDir() (string, error) {
	executable, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.Dir(filepath.Dir(executable)), nil
}

func replaceFile(source, destination string) error {
	return os.Rename(source, destination)
}

func stageUpdate(dataDir string) error {
	_, payload, err := verifyPending(dataDir)
	if err != nil {
		return err
	}
	staged := stagedBinaryPath(dataDir)
	if err = verifyAgentBinary(staged, payload.Version, payload.SHA256); err != nil {
		return err
	}
	current := filepath.Join(dataDir, "bin", "sslguard-agent")
	currentInfo, err := os.Lstat(current)
	if err != nil {
		return err
	}
	if currentInfo.Mode()&os.ModeSymlink != 0 || !currentInfo.Mode().IsRegular() {
		return errors.New("refusing to replace a non-regular Agent executable")
	}
	currentVersion, err := currentBinaryVersion(current)
	if err != nil {
		return err
	}
	currentParts, currentOK := parseVersion(currentVersion)
	targetParts, targetOK := parseVersion(payload.Version)
	if !currentOK || !targetOK || compareVersion(targetParts, currentParts) <= 0 {
		return errors.New("Agent update is not newer than the installed binary")
	}
	if _, err := os.Lstat(statePath(dataDir)); err == nil {
		return errors.New("an Agent update is already being applied")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	previous := previousBinaryPath(dataDir)
	if err = copyFileAtomic(current, previous, currentInfo.Mode().Perm()); err != nil {
		return fmt.Errorf("backup current Agent binary: %w", err)
	}
	state := updateState{Version: payload.Version}
	if err = writeJSONAtomic(statePath(dataDir), state, 0600); err != nil {
		_ = os.Remove(previous)
		return err
	}
	if err = copyFileAtomic(staged, current, 0755); err != nil {
		if restoreErr := copyFileAtomic(previous, current, currentInfo.Mode().Perm()); restoreErr != nil {
			return fmt.Errorf("replace Agent binary: %w; restore previous binary: %v", err, restoreErr)
		}
		_ = os.Remove(statePath(dataDir))
		_ = os.Remove(previous)
		return fmt.Errorf("replace Agent binary: %w", err)
	}
	if err = verifyAgentBinary(current, payload.Version, payload.SHA256); err != nil {
		if restoreErr := copyFileAtomic(previous, current, currentInfo.Mode().Perm()); restoreErr != nil {
			return fmt.Errorf("verify replaced Agent binary: %w; restore previous binary: %v", err, restoreErr)
		}
		_ = os.Remove(statePath(dataDir))
		_ = os.Remove(previous)
		return fmt.Errorf("verify replaced Agent binary: %w", err)
	}
	return nil
}

func prepareStartup(dataDir string) error {
	info, err := os.Lstat(statePath(dataDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() > 4096 {
		return errors.New("Agent update rollback state is unsafe")
	}
	data, err := os.ReadFile(statePath(dataDir))
	if err != nil {
		return err
	}
	var state updateState
	if err = json.Unmarshal(data, &state); err != nil || state.Version == "" {
		return errors.New("Agent update rollback state is invalid")
	}
	if state.Attempts == 0 {
		state.Attempts = 1
		return writeJSONAtomic(statePath(dataDir), state, 0600)
	}
	current := filepath.Join(dataDir, "bin", "sslguard-agent")
	previous := previousBinaryPath(dataDir)
	if err = copyFileAtomic(previous, current, 0755); err != nil {
		return fmt.Errorf("restore previous Agent binary after failed startup: %w", err)
	}
	cleanupUpdateFiles(dataDir)
	return nil
}

func confirmUpdate(dataDir string) error {
	_, payload, err := verifyPending(dataDir)
	if err != nil {
		return err
	}
	currentVersion, err := currentBinaryVersion(filepath.Join(dataDir, "bin", "sslguard-agent"))
	if err != nil {
		return err
	}
	if currentVersion != payload.Version {
		return fmt.Errorf("running Agent version %s does not match pending version %s", currentVersion, payload.Version)
	}
	info, err := os.Lstat(statePath(dataDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() > 4096 {
		return errors.New("Agent update confirmation state is unsafe")
	}
	data, err := os.ReadFile(statePath(dataDir))
	if err != nil {
		return err
	}
	var state updateState
	if err = json.Unmarshal(data, &state); err != nil || state.Version != payload.Version {
		return errors.New("Agent update confirmation state is invalid")
	}
	if err = os.Remove(statePath(dataDir)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	_ = os.Remove(previousBinaryPath(dataDir))
	_ = os.Remove(stagedBinaryPath(dataDir))
	return nil
}

func cleanupUpdateFiles(dataDir string) {
	_ = os.Remove(statePath(dataDir))
	_ = os.Remove(previousBinaryPath(dataDir))
	_ = os.Remove(stagedBinaryPath(dataDir))
	_ = os.Remove(pendingPath(dataDir))
}
