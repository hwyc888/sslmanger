package security

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const vaultKeySize = 32

const NotificationSettingsPurpose = "sslguard-notification-settings-v1"

func ACMEAccountKeyPurpose(caURL, email string) string {
	return "acme-account-key:" + caURL + ":" + email
}

func ACMEAccountKeyPurposeWithEAB(caURL, email, eabKid string) string {
	if eabKid == "" {
		return ACMEAccountKeyPurpose(caURL, email)
	}
	identity := fmt.Sprintf("%d:%s%d:%s%d:%s", len(caURL), caURL, len(email), email, len(eabKid), eabKid)
	sum := sha256.Sum256([]byte(identity))
	return "acme-account-key-v2:" + hex.EncodeToString(sum[:])
}

func ManagedCertificatePrivateKeyPurpose(id string) string {
	return "managed-certificate-key:" + id
}

func ManagedCertificateDNSCredentialPurpose(id string) string {
	return "managed-certificate-dns:" + id
}

type Vault struct {
	aead  cipher.AEAD
	keyID string
}

// NewVault loads or creates the local data-encryption key. The key is stored
// separately from SQLite and is readable only by the service account.
func NewVault(dataDir string) (*Vault, error) {
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return nil, fmt.Errorf("create vault directory: %w", err)
	}
	path := filepath.Join(dataDir, "vault.key")
	key, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		key = make([]byte, vaultKeySize)
		if _, err = io.ReadFull(rand.Reader, key); err != nil {
			return nil, fmt.Errorf("generate vault key: %w", err)
		}
		file, createErr := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if createErr != nil {
			if !os.IsExist(createErr) {
				return nil, fmt.Errorf("create vault key: %w", createErr)
			}
			key, err = os.ReadFile(path)
			if err != nil {
				return nil, fmt.Errorf("read concurrently-created vault key: %w", err)
			}
		} else {
			if _, err = file.Write(key); err != nil {
				file.Close()
				_ = os.Remove(path)
				zeroVaultKey(key)
				return nil, fmt.Errorf("write vault key: %w", err)
			}
			if err = file.Sync(); err != nil {
				file.Close()
				zeroVaultKey(key)
				return nil, fmt.Errorf("sync vault key: %w", err)
			}
			if err = file.Close(); err != nil {
				zeroVaultKey(key)
				return nil, fmt.Errorf("close vault key: %w", err)
			}
		}
	} else if err != nil {
		return nil, fmt.Errorf("read vault key: %w", err)
	}
	if len(key) != vaultKeySize {
		zeroVaultKey(key)
		return nil, fmt.Errorf("invalid vault key length: got %d bytes, want %d", len(key), vaultKeySize)
	}
	if err = os.Chmod(path, 0600); err != nil {
		zeroVaultKey(key)
		return nil, fmt.Errorf("secure vault key permissions: %w", err)
	}
	vault, err := NewVaultFromKey(key)
	zeroVaultKey(key)
	return vault, err
}

// NewVaultFromKey initializes an in-memory Vault from an existing 32-byte key.
// It does not persist or modify the supplied key.
func NewVaultFromKey(key []byte) (*Vault, error) {
	if len(key) != vaultKeySize {
		return nil, fmt.Errorf("invalid vault key length: got %d bytes, want %d", len(key), vaultKeySize)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("initialize vault cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("initialize vault AEAD: %w", err)
	}
	sum := sha256.Sum256(key)
	return &Vault{aead: aead, keyID: hex.EncodeToString(sum[:8])}, nil
}

// GenerateVaultKey creates a new random AES-256 key for an offline key rotation.
func GenerateVaultKey() ([]byte, error) {
	key := make([]byte, vaultKeySize)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		zeroVaultKey(key)
		return nil, fmt.Errorf("generate vault key: %w", err)
	}
	return key, nil
}

// KeyID returns a non-secret identifier derived from the Vault key.
func (v *Vault) KeyID() string {
	if v == nil {
		return ""
	}
	return v.keyID
}

func zeroVaultKey(key []byte) {
	for i := range key {
		key[i] = 0
	}
}

// Encrypt protects a secret with AES-256-GCM and binds it to a purpose string.
func (v *Vault) Encrypt(purpose string, plaintext []byte) ([]byte, error) {
	if v == nil || v.aead == nil {
		return nil, fmt.Errorf("vault is not initialized")
	}
	nonce := make([]byte, v.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate encryption nonce: %w", err)
	}
	sealed := v.aead.Seal(nil, nonce, plaintext, []byte(purpose))
	return append(nonce, sealed...), nil
}

// Decrypt authenticates both the ciphertext and its purpose before returning it.
func (v *Vault) Decrypt(purpose string, ciphertext []byte) ([]byte, error) {
	if v == nil || v.aead == nil {
		return nil, fmt.Errorf("vault is not initialized")
	}
	nonceSize := v.aead.NonceSize()
	if len(ciphertext) < nonceSize+v.aead.Overhead() {
		return nil, fmt.Errorf("encrypted value is truncated")
	}
	plain, err := v.aead.Open(nil, ciphertext[:nonceSize], ciphertext[nonceSize:], []byte(purpose))
	if err != nil {
		return nil, fmt.Errorf("decrypt value: %w", err)
	}
	return plain, nil
}
