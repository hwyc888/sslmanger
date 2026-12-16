//go:build windows

package agentupdate

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const agentServiceName = "SSLGuardAgent"

func Run(args []string) error {
	if len(args) != 1 && len(args) != 3 {
		return errors.New("usage: sslguard-agent-updater apply|confirm|rollback|watchdog [--data-dir PATH]")
	}
	dataDir, err := updaterDataDir()
	if err != nil {
		return err
	}
	if len(args) == 3 {
		if args[1] != "--data-dir" || args[2] == "" {
			return errors.New("updater data directory must be supplied as --data-dir PATH")
		}
		dataDir = filepath.Clean(args[2])
	}
	switch args[0] {
	case "apply":
		return applyUpdate(dataDir)
	case "confirm":
		return confirmUpdate(dataDir)
	case "rollback":
		return rollbackUpdate(dataDir)
	case "watchdog":
		return watchdogUpdate(dataDir)
	default:
		return errors.New("unsupported Agent updater command")
	}
}

func launchHelper(dataDir string) error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	helper := filepath.Join(filepath.Dir(executable), "sslguard-agent-updater.exe")
	watchdog := exec.Command(helper, "watchdog", "--data-dir", dataDir)
	watchdog.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.DETACHED_PROCESS | windows.CREATE_NEW_PROCESS_GROUP,
	}
	if err := watchdog.Start(); err != nil {
		return fmt.Errorf("start Agent updater watchdog: %w", err)
	}
	command := exec.Command(helper, "apply", "--data-dir", dataDir)
	command.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.DETACHED_PROCESS | windows.CREATE_NEW_PROCESS_GROUP,
	}
	if err := command.Start(); err != nil {
		return fmt.Errorf("start Agent updater worker: %w", err)
	}
	return nil
}

func runHelper(dataDir, command string) error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	helper := filepath.Join(filepath.Dir(executable), "sslguard-agent-updater.exe")
	return exec.Command(helper, command, "--data-dir", dataDir).Run()
}

func helperPath(_ string) string {
	executable, _ := os.Executable()
	return filepath.Join(filepath.Dir(executable), "sslguard-agent-updater.exe")
}

func updaterDataDir() (string, error) {
	programData := os.Getenv("PROGRAMDATA")
	if programData == "" {
		programData = `C:\ProgramData`
	}
	return filepath.Join(programData, "SSLGuard", "Agent"), nil
}

func replaceFile(source, destination string) error {
	sourcePath, err := windows.UTF16PtrFromString(source)
	if err != nil {
		return err
	}
	destinationPath, err := windows.UTF16PtrFromString(destination)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(sourcePath, destinationPath, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}

func applyUpdate(dataDir string) error {
	if err := waitForAgentServiceStopped(30 * time.Second); err != nil {
		if stopErr := stopAgentService(); stopErr != nil {
			return fmt.Errorf("wait for Agent service to stop: %w; force stop: %v", err, stopErr)
		}
	}
	executable, err := os.Executable()
	if err != nil {
		return restartExistingAgent(dataDir, err)
	}
	target := filepath.Join(filepath.Dir(executable), "sslguard-agent.exe")
	if _, err := os.Lstat(statePath(dataDir)); err == nil {
		if restoreErr := copyFileAtomic(previousBinaryPath(dataDir), target, 0755); restoreErr != nil {
			return fmt.Errorf("recover interrupted Agent update: %w", restoreErr)
		}
		cleanupUpdateFiles(dataDir)
		return startAgentService()
	} else if !errors.Is(err, os.ErrNotExist) {
		return restartExistingAgent(dataDir, err)
	}
	_, payload, err := verifyPending(dataDir)
	if err != nil {
		return restartExistingAgent(dataDir, err)
	}
	staged := stagedBinaryPath(dataDir)
	if err = verifyAgentBinary(staged, payload.Version, payload.SHA256); err != nil {
		return restartExistingAgent(dataDir, err)
	}
	targetInfo, err := os.Lstat(target)
	if err != nil {
		return restartExistingAgent(dataDir, err)
	}
	if targetInfo.Mode()&os.ModeSymlink != 0 || !targetInfo.Mode().IsRegular() {
		return restartExistingAgent(dataDir, errors.New("refusing to replace a non-regular Agent executable"))
	}
	currentVersion, err := currentBinaryVersion(target)
	if err != nil {
		return restartExistingAgent(dataDir, err)
	}
	currentParts, currentOK := parseVersion(currentVersion)
	targetParts, targetOK := parseVersion(payload.Version)
	if !currentOK || !targetOK || compareVersion(targetParts, currentParts) <= 0 {
		return restartExistingAgent(dataDir, errors.New("Agent update is not newer than the installed binary"))
	}
	if err = copyFileAtomic(target, previousBinaryPath(dataDir), targetInfo.Mode().Perm()); err != nil {
		return restartExistingAgent(dataDir, fmt.Errorf("backup current Agent binary: %w", err))
	}
	if err = writeJSONAtomic(statePath(dataDir), updateState{Version: payload.Version}, 0600); err != nil {
		_ = os.Remove(previousBinaryPath(dataDir))
		return restartExistingAgent(dataDir, err)
	}
	if err = replaceStagedBinary(staged, target); err != nil {
		return restartExistingAgent(dataDir, err)
	}
	if err = verifyAgentBinary(target, payload.Version, payload.SHA256); err != nil {
		return rollbackWindowsUpdate(dataDir, target, targetInfo.Mode().Perm(), err)
	}
	if err = startAgentService(); err != nil {
		return rollbackWindowsUpdate(dataDir, target, targetInfo.Mode().Perm(), err)
	}
	if err = waitForUpgradeConfirmation(dataDir); err != nil {
		return rollbackWindowsUpdate(dataDir, target, targetInfo.Mode().Perm(), err)
	}
	return nil
}

func restartExistingAgent(dataDir string, cause error) error {
	cleanupUpdateFiles(dataDir)
	if err := startAgentService(); err != nil {
		return errors.Join(cause, fmt.Errorf("restart existing Agent after update failure: %w", err))
	}
	return cause
}

func replaceStagedBinary(staged, target string) error {
	temp := target + ".new"
	_ = os.Remove(temp)
	if err := copyFileAtomic(staged, temp, 0755); err != nil {
		return err
	}
	return replaceFile(temp, target)
}

func stopAgentService() error {
	manager, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer manager.Disconnect()
	service, err := manager.OpenService(agentServiceName)
	if err != nil {
		return err
	}
	defer service.Close()
	status, err := service.Query()
	if err != nil {
		return err
	}
	if status.State == svc.Stopped {
		return nil
	}
	if _, err = service.Control(svc.Stop); err != nil && status.State != svc.StopPending {
		return err
	}
	return waitForServiceState(service, svc.Stopped, 30*time.Second)
}

func startAgentService() error {
	manager, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer manager.Disconnect()
	service, err := manager.OpenService(agentServiceName)
	if err != nil {
		return err
	}
	defer service.Close()
	status, err := service.Query()
	if err != nil {
		return err
	}
	if status.State != svc.Running {
		if err = service.Start(); err != nil {
			return err
		}
	}
	return waitForServiceState(service, svc.Running, 30*time.Second)
}

func waitForAgentServiceStopped(timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		status, err := queryAgentService()
		if err != nil {
			return err
		}
		if status.State == svc.Stopped {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return errors.New("Agent service did not stop after the upgrade task completed")
}

func waitForServiceState(service *mgr.Service, expected svc.State, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		status, err := service.Query()
		if err != nil {
			return err
		}
		if status.State == expected {
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return fmt.Errorf("Windows Agent service did not reach state %d within %s", expected, timeout)
}

func waitForUpgradeConfirmation(dataDir string) error {
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Lstat(statePath(dataDir)); errors.Is(err, os.ErrNotExist) {
			return nil
		}
		status, err := queryAgentService()
		if err != nil {
			return err
		}
		if status.State == svc.Stopped {
			return errors.New("updated Agent service stopped before confirming the new version")
		}
		time.Sleep(500 * time.Millisecond)
	}
	return errors.New("updated Agent did not confirm the new version within 90 seconds")
}

func queryAgentService() (svc.Status, error) {
	manager, err := mgr.Connect()
	if err != nil {
		return svc.Status{}, err
	}
	defer manager.Disconnect()
	service, err := manager.OpenService(agentServiceName)
	if err != nil {
		return svc.Status{}, err
	}
	defer service.Close()
	return service.Query()
}

func rollbackWindowsUpdate(dataDir, target string, mode os.FileMode, cause error) error {
	_ = stopAgentService()
	if err := copyFileAtomic(previousBinaryPath(dataDir), target, mode); err != nil {
		return errors.Join(cause, fmt.Errorf("restore previous Agent binary: %w", err))
	}
	cleanupUpdateFiles(dataDir)
	if err := startAgentService(); err != nil {
		return errors.Join(cause, fmt.Errorf("restart previous Agent version: %w", err))
	}
	return cause
}

func watchdogUpdate(dataDir string) error {
	deadline := time.Now().Add(180 * time.Second)
	for {
		if !HasPending(dataDir) {
			return nil
		}
		if NeedsConfirmation(dataDir) {
			if time.Now().After(deadline) {
				return rollbackUpdate(dataDir)
			}
			time.Sleep(1 * time.Second)
			continue
		}
		_, payload, err := verifyPending(dataDir)
		if err != nil {
			cleanupUpdateFiles(dataDir)
			return startAgentService()
		}
		executable, err := os.Executable()
		if err != nil {
			return err
		}
		currentVersion, err := currentBinaryVersion(filepath.Join(filepath.Dir(executable), "sslguard-agent.exe"))
		if err != nil {
			if time.Now().After(deadline) {
				cleanupUpdateFiles(dataDir)
				return startAgentService()
			}
			time.Sleep(1 * time.Second)
			continue
		}
		if currentVersion == payload.Version {
			_ = os.Remove(previousBinaryPath(dataDir))
			_ = os.Remove(stagedBinaryPath(dataDir))
			return nil
		}
		if time.Now().After(deadline) {
			cleanupUpdateFiles(dataDir)
			return startAgentService()
		}
		time.Sleep(1 * time.Second)
	}
}

func rollbackUpdate(dataDir string) error {
	if _, err := os.Lstat(statePath(dataDir)); errors.Is(err, os.ErrNotExist) {
		// SCM can invoke the recovery command for any service failure, not only
		// failed upgrades. Without update state there is nothing to roll back;
		// restarting here would create an endless crash/recovery loop.
		return nil
	} else if err != nil {
		return err
	}
	if err := waitForAgentServiceStopped(30 * time.Second); err != nil {
		if stopErr := stopAgentService(); stopErr != nil {
			return fmt.Errorf("wait for failed Agent service to stop: %w; force stop: %v", err, stopErr)
		}
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	target := filepath.Join(filepath.Dir(executable), "sslguard-agent.exe")
	targetInfo, err := os.Lstat(target)
	if err != nil {
		return err
	}
	if err = copyFileAtomic(previousBinaryPath(dataDir), target, targetInfo.Mode().Perm()); err != nil {
		return fmt.Errorf("restore previous Agent binary: %w", err)
	}
	cleanupUpdateFiles(dataDir)
	return startAgentService()
}

func confirmUpdate(dataDir string) error {
	_, payload, err := verifyPending(dataDir)
	if err != nil {
		return err
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	version, err := currentBinaryVersion(filepath.Join(filepath.Dir(executable), "sslguard-agent.exe"))
	if err != nil {
		return err
	}
	if version != payload.Version {
		return fmt.Errorf("running Agent version %s does not match pending version %s", version, payload.Version)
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
	_ = os.Remove(filepath.Join(filepath.Dir(helperPath(dataDir)), "sslguard-agent.exe.new"))
}
