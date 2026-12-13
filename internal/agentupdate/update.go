package agentupdate

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/hwyc888/sslmanger/internal/security"
)

const (
	maxAgentBinarySize = 100 << 20
	releaseRepository  = "hwyc888/sslmanger"
)

type AgentConfig struct {
	AgentID               string `json:"agentId"`
	CertFile              string `json:"certFile"`
	TaskSigningPublicKey  string `json:"taskSigningPublicKey"`
}

type SignedTask struct {
	ID        string          `json:"id"`
	AgentID   string          `json:"agentId"`
	Kind      string          `json:"kind"`
	Payload   json.RawMessage `json:"payload"`
	CreatedAt time.Time       `json:"createdAt"`
	Signature string          `json:"signature"`
	LeaseToken string          `json:"leaseToken,omitempty"`
}

type UpdatePayload struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

type pendingUpdate struct {
	Task SignedTask `json:"task"`
}

type updateState struct {
	Version  string `json:"version"`
	Attempts int    `json:"attempts"`
}

func Prepare(ctx context.Context, dataDir, currentVersion string, task SignedTask) (json.RawMessage, error) {
	if task.ID == "" || task.Kind != "agent.upgrade" || task.AgentID == "" || task.LeaseToken == "" {
		return nil, errors.New("invalid Agent upgrade task envelope")
	}
	config, err := readAgentConfig(dataDir)
	if err != nil {
		return nil, err
	}
	if config.AgentID != task.AgentID {
		return nil, errors.New("Agent upgrade task belongs to a different Agent")
	}
	publicKey, err := security.DecodeAgentTaskSigningPublicKey(config.TaskSigningPublicKey)
	if err != nil {
		return nil, fmt.Errorf("load pinned task signing key: %w", err)
	}
	if !security.VerifyAgentTaskSignature(publicKey, task.ID, task.AgentID, task.Kind, task.Payload, task.CreatedAt, task.Signature) {
		return nil, errors.New("Agent upgrade task signature verification failed")
	}
	var payload UpdatePayload
	if err := json.Unmarshal(task.Payload, &payload); err != nil {
		return nil, fmt.Errorf("decode Agent upgrade payload: %w", err)
	}
	payload.Version = strings.TrimSpace(payload.Version)
	payload.SHA256 = strings.ToLower(strings.TrimSpace(payload.SHA256))
	targetVersion, ok := parseVersion(payload.Version)
	if !ok {
		return nil, errors.New("Agent upgrade version must use MAJOR.MINOR.PATCH")
	}
	current, ok := parseVersion(currentVersion)
	if !ok {
		return nil, errors.New("running Agent version is invalid")
	}
	if compareVersion(targetVersion, current) < 0 {
		return nil, errors.New("Agent upgrade target cannot be older than the running version")
	}
	if !validSHA256(payload.SHA256) {
		return nil, errors.New("Agent upgrade SHA-256 digest is invalid")
	}
	if runtime.GOOS != "linux" && runtime.GOOS != "windows" || runtime.GOARCH != "amd64" {
		return nil, fmt.Errorf("automatic Agent upgrades are not supported on %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	if compareVersion(targetVersion, current) == 0 {
		result, err := json.Marshal(map[string]string{
			"version": payload.Version,
			"sha256": payload.SHA256,
			"status": "already_installed",
		})
		return result, err
	}

	updatesDir := filepath.Join(dataDir, "updates")
	if err := ensureRealDirectory(updatesDir, 0700); err != nil {
		return nil, err
	}
	if _, err := os.Lstat(pendingPath(dataDir)); err == nil {
		return nil, errors.New("another Agent upgrade is already pending")
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	stagedPath := stagedBinaryPath(dataDir)
	if err := downloadReleaseAgent(ctx, payload.Version, payload.SHA256, stagedPath); err != nil {
		return nil, err
	}
	if err := verifyAgentBinary(stagedPath, payload.Version, payload.SHA256); err != nil {
		_ = os.Remove(stagedPath)
		return nil, err
	}
	encoded, err := json.Marshal(pendingUpdate{Task: task})
	if err != nil {
		return nil, err
	}
	if err := writeNewFile(pendingPath(dataDir), encoded, 0600); err != nil {
		_ = os.Remove(stagedPath)
		return nil, err
	}
	result, err := json.Marshal(map[string]string{
		"version": payload.Version,
		"sha256": payload.SHA256,
		"status": "verified",
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func HasPending(dataDir string) bool {
	info, err := os.Lstat(pendingPath(dataDir))
	return err == nil && info.Mode().IsRegular()
}

func NeedsConfirmation(dataDir string) bool {
	_, err := os.Lstat(statePath(dataDir))
	return err == nil
}

func PendingTask(dataDir string) (SignedTask, UpdatePayload, error) {
	pending, payload, err := verifyPending(dataDir)
	return pending.Task, payload, err
}

func Confirm(dataDir string) error {
	return runHelper(dataDir, "confirm")
}

func RefreshPendingLease(dataDir, taskID, leaseToken string) error {
	if taskID == "" || leaseToken == "" {
		return errors.New("upgrade task ID and lease token are required")
	}
	pending, _, err := verifyPending(dataDir)
	if err != nil {
		return err
	}
	if pending.Task.ID != taskID {
		return errors.New("pending Agent upgrade task ID does not match the leased task")
	}
	pending.Task.LeaseToken = leaseToken
	return writeJSONAtomic(pendingPath(dataDir), pending, 0600)
}

func Cleanup(dataDir string) error {
	if NeedsConfirmation(dataDir) {
		return errors.New("cannot remove Agent update metadata before confirmation")
	}
	if err := os.Remove(pendingPath(dataDir)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	_ = os.Remove(stagedBinaryPath(dataDir))
	_ = os.Remove(previousBinaryPath(dataDir))
	return nil
}

func Cancel(dataDir string) error {
	if NeedsConfirmation(dataDir) {
		return errors.New("cannot cancel an Agent update after binary replacement has started")
	}
	if err := os.Remove(pendingPath(dataDir)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	_ = os.Remove(stagedBinaryPath(dataDir))
	_ = os.Remove(previousBinaryPath(dataDir))
	return nil
}

func Launch(dataDir string) error {
	return launchHelper(dataDir)
}

func readAgentConfig(dataDir string) (AgentConfig, error) {
	path := filepath.Join(dataDir, "agent.json")
	info, err := os.Lstat(path)
	if err != nil {
		return AgentConfig{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return AgentConfig{}, errors.New("Agent configuration must be a regular file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return AgentConfig{}, err
	}
	var config AgentConfig
	if err := json.Unmarshal(data, &config); err != nil {
		return AgentConfig{}, err
	}
	if config.AgentID == "" || config.TaskSigningPublicKey == "" {
		return AgentConfig{}, errors.New("Agent configuration is missing its identity or task-signing key")
	}
	return config, nil
}

func verifyPending(dataDir string) (pendingUpdate, UpdatePayload, error) {
	info, err := os.Lstat(pendingPath(dataDir))
	if err != nil {
		return pendingUpdate{}, UpdatePayload{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() > 64*1024 {
		return pendingUpdate{}, UpdatePayload{}, errors.New("pending Agent update metadata is unsafe")
	}
	data, err := os.ReadFile(pendingPath(dataDir))
	if err != nil {
		return pendingUpdate{}, UpdatePayload{}, err
	}
	var pending pendingUpdate
	if err := json.Unmarshal(data, &pending); err != nil {
		return pendingUpdate{}, UpdatePayload{}, err
	}
	config, err := readAgentConfig(dataDir)
	if err != nil {
		return pendingUpdate{}, UpdatePayload{}, err
	}
	if pending.Task.ID == "" || pending.Task.LeaseToken == "" || pending.Task.AgentID != config.AgentID || pending.Task.Kind != "agent.upgrade" {
		return pendingUpdate{}, UpdatePayload{}, errors.New("pending Agent update task identity or lease is invalid")
	}
	publicKey, err := security.DecodeAgentTaskSigningPublicKey(config.TaskSigningPublicKey)
	if err != nil {
		return pendingUpdate{}, UpdatePayload{}, err
	}
	if !security.VerifyAgentTaskSignature(publicKey, pending.Task.ID, pending.Task.AgentID, pending.Task.Kind, pending.Task.Payload, pending.Task.CreatedAt, pending.Task.Signature) {
		return pendingUpdate{}, UpdatePayload{}, errors.New("pending Agent update signature verification failed")
	}
	var payload UpdatePayload
	if err := json.Unmarshal(pending.Task.Payload, &payload); err != nil {
		return pendingUpdate{}, UpdatePayload{}, err
	}
	payload.Version = strings.TrimSpace(payload.Version)
	payload.SHA256 = strings.ToLower(strings.TrimSpace(payload.SHA256))
	if _, ok := parseVersion(payload.Version); !ok || !validSHA256(payload.SHA256) {
		return pendingUpdate{}, UpdatePayload{}, errors.New("pending Agent update payload is invalid")
	}
	return pending, payload, nil
}

func verifyAgentBinary(path, version, expectedSHA256 string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxAgentBinarySize {
		return errors.New("downloaded Agent binary is not a safe regular file or exceeds 100 MiB")
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	hash := sha256.New()
	_, copyErr := io.Copy(hash, io.LimitReader(file, maxAgentBinarySize+1))
	closeErr := file.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if hex.EncodeToString(hash.Sum(nil)) != expectedSHA256 {
		return errors.New("downloaded Agent binary SHA-256 does not match the signed upgrade task")
	}
	versionContext, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	command := exec.CommandContext(versionContext, path, "version")
	output, err := command.Output()
	if err != nil {
		return fmt.Errorf("run downloaded Agent version check: %w", err)
	}
	fields := strings.Fields(string(output))
	if len(fields) < 3 || fields[0] != "SSLGuard" || fields[1] != "Agent" || fields[2] != version {
		return fmt.Errorf("downloaded Agent reports an unexpected version: %s", strings.TrimSpace(string(output)))
	}
	return nil
}

func downloadReleaseAgent(ctx context.Context, version, expectedSHA256, destination string) error {
	assetName := "sslguard-agent-" + version + "-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		assetName += ".exe"
	}
	downloadURL := "https://github.com/" + releaseRepository + "/releases/download/v" + version + "/" + assetName
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		DisableCompression: true,
	}
	client := &http.Client{
		Timeout: 3 * time.Minute,
		Transport: transport,
		CheckRedirect: checkReleaseRedirect,
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, downloadURL, nil)
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("download Agent release asset: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("Agent release download returned %s", response.Status)
	}
	if response.ContentLength > maxAgentBinarySize {
		return errors.New("Agent release asset exceeds 100 MiB")
	}
	temp, err := os.CreateTemp(filepath.Dir(destination), ".agent-update-*.tmp")
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	defer os.Remove(tempPath)
	if err = temp.Chmod(0755); err != nil {
		temp.Close()
		return err
	}
	hash := sha256.New()
	written, err := io.Copy(io.MultiWriter(temp, hash), io.LimitReader(response.Body, maxAgentBinarySize+1))
	if err != nil {
		temp.Close()
		return err
	}
	if written <= 0 || written > maxAgentBinarySize {
		temp.Close()
		return errors.New("Agent release asset is empty or exceeds 100 MiB")
	}
	if err = temp.Sync(); err != nil {
		temp.Close()
		return err
	}
	if err = temp.Close(); err != nil {
		return err
	}
	if hex.EncodeToString(hash.Sum(nil)) != expectedSHA256 {
		return errors.New("Agent release asset SHA-256 does not match the signed upgrade task")
	}
	if err = replaceFile(tempPath, destination); err != nil {
		return err
	}
	return nil
}

func checkReleaseRedirect(request *http.Request, via []*http.Request) error {
	if len(via) >= 5 || request.URL.Scheme != "https" || request.URL.User != nil {
		return errors.New("Agent update download redirect is not allowed")
	}
	switch strings.ToLower(request.URL.Hostname()) {
	case "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com":
		if request.URL.Port() != "" && request.URL.Port() != "443" {
			return errors.New("Agent update download redirect used an unexpected port")
		}
		return nil
	default:
		return errors.New("Agent update download redirected to an untrusted host")
	}
}

func stagedBinaryPath(dataDir string) string {
	name := "sslguard-agent.new"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return filepath.Join(dataDir, "updates", name)
}

func pendingPath(dataDir string) string {
	return filepath.Join(dataDir, "updates", "pending.json")
}

func statePath(dataDir string) string {
	return filepath.Join(dataDir, "updates", "state.json")
}

func previousBinaryPath(dataDir string) string {
	name := "previous-agent"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return filepath.Join(dataDir, "updates", name)
}

func parseVersion(value string) ([3]uint64, bool) {
	var version [3]uint64
	parts := strings.Split(value, ".")
	if len(parts) != 3 {
		return version, false
	}
	for i, part := range parts {
		if part == "" || (len(part) > 1 && part[0] == '0') {
			return version, false
		}
		for _, char := range part {
			if char < '0' || char > '9' {
				return version, false
			}
		}
		number, err := parseVersionNumber(part)
		if err != nil {
			return version, false
		}
		version[i] = number
	}
	return version, true
}

func compareVersion(a, b [3]uint64) int {
	for i := range a {
		if a[i] > b[i] {
			return 1
		}
		if a[i] < b[i] {
			return -1
		}
	}
	return 0
}

func validSHA256(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, char := range value {
		if !(char >= '0' && char <= '9') && !(char >= 'a' && char <= 'f') {
			return false
		}
	}
	return true
}

func parseVersionNumber(value string) (uint64, error) {
	var number uint64
	for _, char := range value {
		if char < '0' || char > '9' {
			return 0, errors.New("invalid version number")
		}
		digit := uint64(char - '0')
		if number > (^uint64(0)-digit)/10 {
			return 0, errors.New("version number overflows")
		}
		number = number*10 + digit
	}
	return number, nil
}

func ensureRealDirectory(path string, mode os.FileMode) error {
	if err := os.MkdirAll(path, mode); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("update path %s is not a real directory", path)
	}
	return os.Chmod(path, mode)
}

func writeNewFile(path string, data []byte, mode os.FileMode) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if err = file.Chmod(mode); err == nil {
		_, err = file.Write(data)
	}
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil {
		_ = os.Remove(path)
		return err
	}
	return closeErr
}

func writeJSONAtomic(path string, value any, mode os.FileMode) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	temp, err := os.CreateTemp(filepath.Dir(path), ".agent-update-state-*.tmp")
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	defer os.Remove(tempPath)
	if err = temp.Chmod(mode); err == nil {
		_, err = temp.Write(data)
	}
	if err == nil {
		err = temp.Sync()
	}
	if closeErr := temp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return replaceFile(tempPath, path)
}

func copyFileAtomic(source, destination string, mode os.FileMode) error {
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer input.Close()
	temp, err := os.CreateTemp(filepath.Dir(destination), ".agent-update-copy-*.tmp")
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	defer os.Remove(tempPath)
	if err = temp.Chmod(mode); err == nil {
		_, err = io.Copy(temp, input)
	}
	if err == nil {
		err = temp.Sync()
	}
	if closeErr := temp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return replaceFile(tempPath, destination)
}

func currentBinaryVersion(path string) (string, error) {
	versionContext, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	output, err := exec.CommandContext(versionContext, path, "version").Output()
	if err != nil {
		return "", err
	}
	fields := strings.Fields(string(output))
	if len(fields) < 3 || fields[0] != "SSLGuard" || fields[1] != "Agent" {
		return "", errors.New("current Agent returned an invalid version response")
	}
	return fields[2], nil
}
