package backup

import (
	"archive/zip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/scrypt"

	"github.com/hwyc888/sslmanger/internal/acme"
	"github.com/hwyc888/sslmanger/internal/notifications"
	"github.com/hwyc888/sslmanger/internal/security"
	"github.com/hwyc888/sslmanger/internal/storage"
)

const (
	backupMagic   = "SSLGUARD-BACKUP"
	backupVersion = byte(1)
	saltSize      = 16
	ivSize        = aes.BlockSize
	tagSize       = sha256.Size
	keySize       = 64
	kdfN          = 1 << 15
	kdfR          = 8
	kdfP          = 1
	maxManifest   = 1 << 20
	maxFileSize   = 1 << 30
	maxTotalSize  = 2 << 30
)

var requiredFiles = []string{"vault.key", "agent-ca.crt", "agent-ca.key"}
var allowedFiles = map[string]bool{
	"sslguard.db": true, "vault.key": true, "agent-ca.crt": true, "agent-ca.key": true,
	"admin.token": true, "enrollment.token": true, "server.crt": true, "server.key": true,
	security.AgentTaskSigningKeyFile: true,
}

type manifest struct {
	Version   int       `json:"version"`
	CreatedAt time.Time `json:"createdAt"`
	Files     []string  `json:"files"`
}

type archiveEntry struct {
	name string
	path string
	data []byte
	mode os.FileMode
}

func Create(dataDir, outputPath string, passphrase []byte) error {
	if err := validatePassphrase(passphrase); err != nil {
		return err
	}
	dataDir, err := filepath.Abs(dataDir)
	if err != nil {
		return err
	}
	if err := ensureOutsideDataDir(dataDir, outputPath); err != nil {
		return err
	}
	if err := ensureNewPath(outputPath); err != nil {
		return err
	}
	dbPath := filepath.Join(dataDir, "sslguard.db")
	if err := requireRegularFile(dbPath); err != nil {
		return fmt.Errorf("database: %w", err)
	}
	for _, name := range requiredFiles {
		if err := requireRegularFile(filepath.Join(dataDir, name)); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	vaultKey, err := os.ReadFile(filepath.Join(dataDir, "vault.key"))
	if err != nil {
		return err
	}
	defer zeroBytes(vaultKey)
	if len(vaultKey) != 32 {
		return fmt.Errorf("vault.key has an unsupported size")
	}
	if err := validateAuthorityFiles(dataDir); err != nil {
		return err
	}
	if err := validateServerCertificatePair(dataDir); err != nil {
		return err
	}
	if err := security.ValidateAgentTaskSigningKeyFile(dataDir); err != nil {
		return fmt.Errorf("validate Agent task signing key: %w", err)
	}

	tempDir, err := os.MkdirTemp("", "sslguard-backup-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tempDir)

	store, err := storage.Open(dbPath)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	if err = store.IntegrityCheck(); err == nil {
		err = validateTaskSigningKeyForStore(dataDir, store)
	}
	if err == nil {
		var vault *security.Vault
		vault, err = security.NewVault(dataDir)
		if err == nil {
			err = acme.New(store, vault, 80).ValidateStoredSecrets()
		}
		if err == nil {
			_, err = notifications.New(store, vault).GetSettings()
		}
		if err == nil {
			err = store.ValidateApprovalPayloads(vault)
		}
		if err == nil {
			err = store.BackupTo(filepath.Join(tempDir, "sslguard.db"))
		}
	}
	closeErr := store.Close()
	if err != nil {
		return fmt.Errorf("snapshot database: %w", err)
	}
	if closeErr != nil {
		return closeErr
	}

	entries := []archiveEntry{{name: "sslguard.db", path: filepath.Join(tempDir, "sslguard.db"), mode: 0600}}
	for _, name := range requiredFiles {
		if err := appendFileEntry(&entries, dataDir, name, true); err != nil {
			return err
		}
	}
	for _, token := range []struct {
		name string
		env  string
	}{
		{name: "admin.token", env: "SSLGUARD_ADMIN_TOKEN"},
		{name: "enrollment.token", env: "SSLGUARD_ENROLLMENT_TOKEN"},
	} {
		if err := appendTokenEntry(&entries, dataDir, token.name, token.env); err != nil {
			return err
		}
	}
	for _, name := range []string{"server.crt", "server.key", security.AgentTaskSigningKeyFile} {
		if err := appendFileEntry(&entries, dataDir, name, false); err != nil {
			return err
		}
	}

	defer func() {
		for i := range entries {
			zeroBytes(entries[i].data)
		}
	}()
	archivePath := filepath.Join(tempDir, "payload.zip")
	if err := writeArchive(archivePath, entries); err != nil {
		return err
	}
	return encryptFile(archivePath, outputPath, passphrase)
}

func Restore(backupPath, targetDir string, passphrase []byte) error {
	if err := validatePassphrase(passphrase); err != nil {
		return err
	}
	if err := ensureNewPath(targetDir); err != nil {
		return err
	}
	if err := requireRegularFile(backupPath); err != nil {
		return fmt.Errorf("backup file: %w", err)
	}
	targetDir, err := filepath.Abs(targetDir)
	if err != nil {
		return err
	}
	parent := filepath.Dir(targetDir)
	tempRoot, err := os.MkdirTemp(parent, ".sslguard-restore-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tempRoot)

	archivePath := filepath.Join(tempRoot, "payload.zip")
	if err := decryptFile(backupPath, archivePath, passphrase); err != nil {
		return err
	}
	dataDir := filepath.Join(tempRoot, "data")
	if err := os.Mkdir(dataDir, 0700); err != nil {
		return err
	}
	if err := extractArchive(archivePath, dataDir); err != nil {
		return err
	}
	if err := validateRestoredData(dataDir); err != nil {
		return fmt.Errorf("restored data validation failed: %w", err)
	}
	if err := os.Remove(archivePath); err != nil {
		return err
	}
	if err := publishDataDirectory(dataDir, targetDir); err != nil {
		return fmt.Errorf("install restored data directory: %w", err)
	}
	return nil
}

func validatePassphrase(passphrase []byte) error {
	if len(passphrase) < 12 {
		return fmt.Errorf("backup passphrase must contain at least 12 bytes")
	}
	return nil
}

func ensureNewPath(path string) error {
	if path == "" {
		return fmt.Errorf("destination path is required")
	}
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("destination already exists: %s", path)
	} else if !os.IsNotExist(err) {
		return err
	}
	return os.MkdirAll(filepath.Dir(path), 0700)
}

func ensureOutsideDataDir(dataDir, outputPath string) error {
	resolvedDataDir, err := resolvePath(dataDir)
	if err != nil {
		return err
	}
	resolvedOutput, err := resolvePath(outputPath)
	if err != nil {
		return err
	}
	relative, err := filepath.Rel(resolvedDataDir, resolvedOutput)
	if err != nil {
		return err
	}
	if relative == "." || (relative != ".." && !strings.HasPrefix(relative, ".."+string(os.PathSeparator))) {
		return fmt.Errorf("backup output must be outside the SSLGuard data directory")
	}
	return nil
}

func resolvePath(path string) (string, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	current := absolute
	missing := make([]string, 0, 4)
	for {
		resolved, resolveErr := filepath.EvalSymlinks(current)
		if resolveErr == nil {
			for i := len(missing) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, missing[i])
			}
			return filepath.Clean(resolved), nil
		}
		if !os.IsNotExist(resolveErr) {
			return "", resolveErr
		}
		parent := filepath.Dir(current)
		if parent == current {
			return "", resolveErr
		}
		missing = append(missing, filepath.Base(current))
		current = parent
	}
}

func requireRegularFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("expected a regular file")
	}
	return nil
}

func appendFileEntry(entries *[]archiveEntry, dataDir, name string, required bool) error {
	path := filepath.Join(dataDir, name)
	info, err := os.Lstat(path)
	if os.IsNotExist(err) && !required {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s must be a regular file", name)
	}
	if info.Size() < 0 || info.Size() > maxFileSize {
		return fmt.Errorf("%s exceeds the maximum backup file size", name)
	}
	*entries = append(*entries, archiveEntry{name: name, path: path, mode: modeFor(name)})
	return nil
}

func appendTokenEntry(entries *[]archiveEntry, dataDir, name, envName string) error {
	if value := os.Getenv(envName); value != "" {
		*entries = append(*entries, archiveEntry{name: name, data: []byte(value), mode: 0600})
		return nil
	}
	return appendFileEntry(entries, dataDir, name, false)
}

func modeFor(name string) os.FileMode {
	switch name {
	case "agent-ca.crt", "server.crt":
		return 0644
	default:
		return 0600
	}
}

func writeArchive(path string, entries []archiveEntry) error {
	var total int64
	for _, entry := range entries {
		size := int64(len(entry.data))
		if entry.data == nil {
			info, err := os.Stat(entry.path)
			if err != nil {
				return err
			}
			size = info.Size()
		}
		if size < 0 || size > maxFileSize || total > maxTotalSize-size {
			return fmt.Errorf("backup contents exceed the supported size")
		}
		total += size
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	zipWriter := zip.NewWriter(file)
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.name)
	}
	sort.Strings(names)
	manifestBytes, err := json.Marshal(manifest{Version: 1, CreatedAt: time.Now().UTC(), Files: names})
	if err == nil {
		err = writeZipEntry(zipWriter, "manifest.json", manifestBytes, 0600)
	}
	for _, entry := range entries {
		if err != nil {
			break
		}
		header := &zip.FileHeader{Name: entry.name, Method: zip.Deflate}
		header.SetMode(entry.mode)
		writer, createErr := zipWriter.CreateHeader(header)
		if createErr != nil {
			err = createErr
			break
		}
		if entry.data != nil {
			_, err = writer.Write(entry.data)
		} else {
			var input *os.File
			input, err = os.Open(entry.path)
			if err == nil {
				_, err = io.Copy(writer, input)
				closeErr := input.Close()
				if err == nil {
					err = closeErr
				}
			}
		}
	}
	closeZipErr := zipWriter.Close()
	if err == nil {
		err = closeZipErr
	}
	if err == nil {
		err = file.Sync()
	}
	closeFileErr := file.Close()
	if err == nil {
		err = closeFileErr
	}
	if err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

func writeZipEntry(writer *zip.Writer, name string, data []byte, mode os.FileMode) error {
	header := &zip.FileHeader{Name: name, Method: zip.Deflate}
	header.SetMode(mode)
	entry, err := writer.CreateHeader(header)
	if err != nil {
		return err
	}
	_, err = entry.Write(data)
	return err
}

func encryptFile(sourcePath, destinationPath string, passphrase []byte) error {
	if err := ensureNewPath(destinationPath); err != nil {
		return err
	}
	input, err := os.Open(sourcePath)
	if err != nil {
		return err
	}
	defer input.Close()
	info, err := input.Stat()
	if err != nil {
		return err
	}
	if info.Size() > maxTotalSize+(16<<20) {
		return fmt.Errorf("backup archive exceeds the supported size")
	}

	salt := make([]byte, saltSize)
	iv := make([]byte, ivSize)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	if _, err := rand.Read(iv); err != nil {
		return err
	}
	key, err := scrypt.Key(passphrase, salt, kdfN, kdfR, kdfP, keySize)
	if err != nil {
		return err
	}
	defer zeroBytes(key)

	block, err := aes.NewCipher(key[:32])
	if err != nil {
		return err
	}
	header := make([]byte, 0, len(backupMagic)+1+saltSize+ivSize)
	header = append(header, []byte(backupMagic)...)
	header = append(header, backupVersion)
	header = append(header, salt...)
	header = append(header, iv...)

	parent := filepath.Dir(destinationPath)
	temp, err := os.CreateTemp(parent, ".sslguard-backup-*.tmp")
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	defer os.Remove(tempPath)
	if err := temp.Chmod(0600); err != nil {
		temp.Close()
		return err
	}
	mac := hmac.New(sha256.New, key[32:])
	_, _ = mac.Write(header)
	if _, err := temp.Write(header); err != nil {
		temp.Close()
		return err
	}
	stream := cipher.NewCTR(block, iv)
	writer := cipher.StreamWriter{S: stream, W: io.MultiWriter(temp, mac)}
	if _, err := io.Copy(writer, input); err != nil {
		temp.Close()
		return err
	}
	if _, err := temp.Write(mac.Sum(nil)); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if err := os.Link(tempPath, destinationPath); err != nil {
		return err
	}
	return os.Chmod(destinationPath, 0600)
}

func decryptFile(sourcePath, destinationPath string, passphrase []byte) error {
	input, err := os.Open(sourcePath)
	if err != nil {
		return err
	}
	defer input.Close()
	info, err := input.Stat()
	if err != nil {
		return err
	}
	headerLen := len(backupMagic) + 1 + saltSize + ivSize
	if info.Size() > int64(maxTotalSize+(16<<20))+int64(headerLen+tagSize) {
		return fmt.Errorf("backup file exceeds the supported size")
	}
	if info.Size() < int64(headerLen+tagSize) {
		return fmt.Errorf("backup file is truncated")
	}
	header := make([]byte, headerLen)
	if _, err := io.ReadFull(input, header); err != nil {
		return err
	}
	if string(header[:len(backupMagic)]) != backupMagic || header[len(backupMagic)] != backupVersion {
		return fmt.Errorf("unsupported backup format")
	}
	saltStart := len(backupMagic) + 1
	salt := header[saltStart : saltStart+saltSize]
	iv := header[saltStart+saltSize:]
	ciphertextSize := info.Size() - int64(headerLen+tagSize)
	key, err := scrypt.Key(passphrase, salt, kdfN, kdfR, kdfP, keySize)
	if err != nil {
		return err
	}
	defer zeroBytes(key)
	block, err := aes.NewCipher(key[:32])
	if err != nil {
		return err
	}
	mac := hmac.New(sha256.New, key[32:])
	_, _ = mac.Write(header)
	temp, err := os.OpenFile(destinationPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	ok := false
	defer func() {
		_ = temp.Close()
		if !ok {
			_ = os.Remove(tempPath)
		}
	}()
	ciphertext := io.LimitReader(input, ciphertextSize)
	tee := io.TeeReader(ciphertext, mac)
	stream := cipher.NewCTR(block, iv)
	reader := cipher.StreamReader{S: stream, R: tee}
	written, err := io.Copy(temp, reader)
	if err != nil {
		return err
	}
	if written != ciphertextSize {
		return fmt.Errorf("backup file is truncated")
	}
	tag := make([]byte, tagSize)
	if _, err := io.ReadFull(input, tag); err != nil {
		return err
	}
	if !hmac.Equal(tag, mac.Sum(nil)) {
		return fmt.Errorf("backup authentication failed; passphrase may be incorrect or file may be damaged")
	}
	if err := temp.Sync(); err != nil {
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	ok = true
	return nil
}

func extractArchive(archivePath, dataDir string) error {
	reader, err := zip.OpenReader(archivePath)
	if err != nil {
		return err
	}
	defer reader.Close()

	seen := make(map[string]bool)
	var savedManifest manifest
	manifestFound := false
	var total uint64
	for _, file := range reader.File {
		if file.Name == "manifest.json" {
			if manifestFound {
				return fmt.Errorf("duplicate backup manifest")
			}
			manifestFound = true
			entry, openErr := file.Open()
			if openErr != nil {
				return openErr
			}
			data, readErr := io.ReadAll(io.LimitReader(entry, maxManifest+1))
			closeErr := entry.Close()
			if readErr != nil {
				return readErr
			}
			if closeErr != nil {
				return closeErr
			}
			if len(data) > maxManifest {
				return fmt.Errorf("backup manifest is too large")
			}
			if err := json.Unmarshal(data, &savedManifest); err != nil {
				return fmt.Errorf("invalid backup manifest: %w", err)
			}
			continue
		}
		if !allowedFiles[file.Name] || strings.Contains(file.Name, "/") || strings.Contains(file.Name, "\\") || file.Mode()&os.ModeSymlink != 0 || file.FileInfo().IsDir() {
			return fmt.Errorf("backup contains an unsupported file entry")
		}
		if seen[file.Name] {
			return fmt.Errorf("backup contains duplicate file %s", file.Name)
		}
		if file.UncompressedSize64 > maxFileSize || total > maxTotalSize-file.UncompressedSize64 {
			return fmt.Errorf("backup expands beyond the supported size")
		}
		seen[file.Name] = true
		total += file.UncompressedSize64
		outputPath := filepath.Join(dataDir, file.Name)
		output, err := os.OpenFile(outputPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, modeFor(file.Name))
		if err != nil {
			return err
		}
		entry, err := file.Open()
		if err != nil {
			output.Close()
			return err
		}
		written, copyErr := io.Copy(output, io.LimitReader(entry, int64(file.UncompressedSize64)+1))
		closeEntryErr := entry.Close()
		if copyErr == nil {
			copyErr = closeEntryErr
		}
		if copyErr == nil && uint64(written) != file.UncompressedSize64 {
			copyErr = fmt.Errorf("backup entry %s has an invalid size", file.Name)
		}
		if copyErr == nil {
			copyErr = output.Sync()
		}
		closeOutputErr := output.Close()
		if copyErr == nil {
			copyErr = closeOutputErr
		}
		if copyErr != nil {
			return copyErr
		}
	}
	if !manifestFound || savedManifest.Version != 1 {
		return fmt.Errorf("backup manifest is missing or unsupported")
	}
	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	sort.Strings(names)
	sort.Strings(savedManifest.Files)
	if len(names) != len(savedManifest.Files) {
		return fmt.Errorf("backup manifest file list does not match archive")
	}
	for i := range names {
		if names[i] != savedManifest.Files[i] {
			return fmt.Errorf("backup manifest file list does not match archive")
		}
	}
	for _, name := range append([]string{"sslguard.db"}, requiredFiles...) {
		if !seen[name] {
			return fmt.Errorf("backup is missing required file %s", name)
		}
	}
	if seen["server.crt"] != seen["server.key"] {
		return fmt.Errorf("backup contains an incomplete server TLS key pair")
	}
	return nil
}

func validateRestoredData(dataDir string) error {
	vaultKey, err := os.ReadFile(filepath.Join(dataDir, "vault.key"))
	if err != nil {
		return err
	}
	defer zeroBytes(vaultKey)
	if len(vaultKey) != 32 {
		return fmt.Errorf("vault.key has an unsupported size")
	}
	for _, name := range []string{"admin.token", "enrollment.token"} {
		path := filepath.Join(dataDir, name)
		if value, readErr := os.ReadFile(path); readErr == nil && len(value) < 32 {
			return fmt.Errorf("%s is too short", name)
		} else if readErr != nil && !os.IsNotExist(readErr) {
			return readErr
		}
	}
	if err := validateAuthorityFiles(dataDir); err != nil {
		return err
	}
	if err := validateServerCertificatePair(dataDir); err != nil {
		return err
	}
	store, err := storage.Open(filepath.Join(dataDir, "sslguard.db"))
	if err != nil {
		return err
	}
	defer store.Close()
	if err := store.IntegrityCheck(); err != nil {
		return err
	}
	if err := validateTaskSigningKeyForStore(dataDir, store); err != nil {
		return err
	}
	vault, err := security.NewVault(dataDir)
	if err != nil {
		return err
	}
	if err := acme.New(store, vault, 80).ValidateStoredSecrets(); err != nil {
		return err
	}
	if _, err := notifications.New(store, vault).GetSettings(); err != nil {
		return err
	}
	if err := store.ValidateApprovalPayloads(vault); err != nil {
		return fmt.Errorf("validate approval payloads: %w", err)
	}
	return nil
}

func validateAuthorityFiles(dataDir string) error {
	ca, err := security.EnsureAuthority(dataDir)
	if err != nil {
		return fmt.Errorf("validate Agent CA: %w", err)
	}
	if ca.Certificate == nil || ca.PrivateKey == nil {
		return fmt.Errorf("Agent CA is incomplete")
	}
	return nil
}

func validateTaskSigningKeyForStore(dataDir string, store *storage.Store) error {
	_, err := security.LoadAgentTaskSigningKey(dataDir)
	if err == nil {
		return nil
	}
	if !os.IsNotExist(err) {
		return fmt.Errorf("validate Agent task signing key: %w", err)
	}
	hasSignedTasks, err := store.HasSignedAgentTasks()
	if err != nil {
		return err
	}
	if hasSignedTasks {
		return fmt.Errorf("%s is missing but the database contains signed Agent tasks", security.AgentTaskSigningKeyFile)
	}
	return nil
}

func validateServerCertificatePair(dataDir string) error {
	certPath := filepath.Join(dataDir, "server.crt")
	keyPath := filepath.Join(dataDir, "server.key")
	_, certErr := os.Lstat(certPath)
	_, keyErr := os.Lstat(keyPath)
	certExists := certErr == nil
	keyExists := keyErr == nil
	if certErr != nil && !os.IsNotExist(certErr) {
		return certErr
	}
	if keyErr != nil && !os.IsNotExist(keyErr) {
		return keyErr
	}
	if certExists != keyExists {
		return fmt.Errorf("server.crt and server.key must be backed up together")
	}
	if certExists {
		if err := requireRegularFile(certPath); err != nil {
			return err
		}
		if err := requireRegularFile(keyPath); err != nil {
			return err
		}
		if _, err := tls.LoadX509KeyPair(certPath, keyPath); err != nil {
			return fmt.Errorf("validate server TLS key pair: %w", err)
		}
	}
	return nil
}

func zeroBytes(value []byte) {
	for i := range value {
		value[i] = 0
	}
}
