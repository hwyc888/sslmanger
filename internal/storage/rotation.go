package storage

import (
	"database/sql"
	"fmt"

	"github.com/hwyc888/sslmanger/internal/security"
)

// ReencryptVaultSecrets rotates every Vault-protected value in one SQLite
// transaction. The caller must persist newVault's key only after this commits.
func (s *Store) ReencryptVaultSecrets(oldVault, newVault *security.Vault) error {
	if oldVault == nil || newVault == nil {
		return fmt.Errorf("old and new Vaults are required")
	}
	if oldVault.KeyID() == "" || newVault.KeyID() == "" || oldVault.KeyID() == newVault.KeyID() {
		return fmt.Errorf("a distinct initialized Vault key is required")
	}

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	type accountRow struct {
		caURL, email string
		ciphertext   []byte
	}
	accountRows, err := tx.Query(`SELECT ca_url,email,private_key_encrypted FROM acme_accounts ORDER BY ca_url,email`)
	if err != nil {
		return err
	}
	accounts := make([]accountRow, 0)
	for accountRows.Next() {
		var item accountRow
		if err := accountRows.Scan(&item.caURL, &item.email, &item.ciphertext); err != nil {
			accountRows.Close()
			return err
		}
		accounts = append(accounts, item)
	}
	if err := accountRows.Err(); err != nil {
		accountRows.Close()
		return err
	}
	if err := accountRows.Close(); err != nil {
		return err
	}
	for _, item := range accounts {
		encrypted, err := reencryptVaultValue(oldVault, newVault,
			security.ACMEAccountKeyPurpose(item.caURL, item.email), item.ciphertext)
		if err != nil {
			return fmt.Errorf("reencrypt ACME account %s: %w", item.email, err)
		}
		if encrypted == nil {
			continue
		}
		if _, err := tx.Exec(`UPDATE acme_accounts SET private_key_encrypted=? WHERE ca_url=? AND email=?`,
			encrypted, item.caURL, item.email); err != nil {
			return err
		}
	}

	type certificateRow struct {
		id, purpose string
		privateKey  []byte
		dnsToken    []byte
	}
	certificateRows, err := tx.Query(`SELECT id,private_key_encrypted,dns_credential_encrypted FROM managed_certificates ORDER BY id`)
	if err != nil {
		return err
	}
	certificates := make([]certificateRow, 0)
	for certificateRows.Next() {
		var item certificateRow
		if err := certificateRows.Scan(&item.id, &item.privateKey, &item.dnsToken); err != nil {
			certificateRows.Close()
			return err
		}
		certificates = append(certificates, item)
	}
	if err := certificateRows.Err(); err != nil {
		certificateRows.Close()
		return err
	}
	if err := certificateRows.Close(); err != nil {
		return err
	}
	for _, item := range certificates {
		privateKey, err := reencryptVaultValue(oldVault, newVault,
			security.ManagedCertificatePrivateKeyPurpose(item.id), item.privateKey)
		if err != nil {
			return fmt.Errorf("reencrypt managed certificate %s private key: %w", item.id, err)
		}
		dnsToken, err := reencryptVaultValue(oldVault, newVault,
			security.ManagedCertificateDNSCredentialPurpose(item.id), item.dnsToken)
		if err != nil {
			return fmt.Errorf("reencrypt managed certificate %s DNS credential: %w", item.id, err)
		}
		if privateKey == nil && dnsToken == nil {
			continue
		}
		if privateKey == nil {
			privateKey = item.privateKey
		}
		if dnsToken == nil {
			dnsToken = item.dnsToken
		}
		if _, err := tx.Exec(`UPDATE managed_certificates SET private_key_encrypted=?,dns_credential_encrypted=? WHERE id=?`,
			privateKey, dnsToken, item.id); err != nil {
			return err
		}
	}

	type versionRow struct {
		id, certificateID string
		privateKey        []byte
		dnsToken          []byte
	}
	versionRows, err := tx.Query(`SELECT id,certificate_id,private_key_encrypted,dns_credential_encrypted
FROM managed_certificate_versions ORDER BY certificate_id,version_number`)
	if err != nil {
		return err
	}
	versions := make([]versionRow, 0)
	for versionRows.Next() {
		var item versionRow
		if err := versionRows.Scan(&item.id, &item.certificateID, &item.privateKey, &item.dnsToken); err != nil {
			versionRows.Close()
			return err
		}
		versions = append(versions, item)
	}
	if err := versionRows.Err(); err != nil {
		versionRows.Close()
		return err
	}
	if err := versionRows.Close(); err != nil {
		return err
	}
	for _, item := range versions {
		privateKey, err := reencryptVaultValue(oldVault, newVault,
			security.ManagedCertificatePrivateKeyPurpose(item.certificateID), item.privateKey)
		if err != nil {
			return fmt.Errorf("reencrypt certificate version %s private key: %w", item.id, err)
		}
		dnsToken, err := reencryptVaultValue(oldVault, newVault,
			security.ManagedCertificateDNSCredentialPurpose(item.certificateID), item.dnsToken)
		if err != nil {
			return fmt.Errorf("reencrypt certificate version %s DNS credential: %w", item.id, err)
		}
		if privateKey == nil && dnsToken == nil {
			continue
		}
		if privateKey == nil {
			privateKey = item.privateKey
		}
		if dnsToken == nil {
			dnsToken = item.dnsToken
		}
		if _, err := tx.Exec(`UPDATE managed_certificate_versions
SET private_key_encrypted=?,dns_credential_encrypted=? WHERE id=?`,
			privateKey, dnsToken, item.id); err != nil {
			return err
		}
	}

	var notificationCiphertext []byte
	err = tx.QueryRow("SELECT config_encrypted FROM notification_settings WHERE id=1").Scan(&notificationCiphertext)
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	if err == nil {
		encrypted, encryptErr := reencryptVaultValue(oldVault, newVault,
			security.NotificationSettingsPurpose, notificationCiphertext)
		if encryptErr != nil {
			return fmt.Errorf("reencrypt notification settings: %w", encryptErr)
		}
		if encrypted != nil {
			if _, err := tx.Exec("UPDATE notification_settings SET config_encrypted=? WHERE id=1", encrypted); err != nil {
				return err
			}
		}
	}

	return tx.Commit()
}

func reencryptVaultValue(oldVault, newVault *security.Vault, purpose string, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) == 0 {
		return nil, nil
	}
	plaintext, err := oldVault.Decrypt(purpose, ciphertext)
	if err != nil {
		return nil, err
	}
	defer zeroVaultPlaintext(plaintext)
	return newVault.Encrypt(purpose, plaintext)
}

func zeroVaultPlaintext(value []byte) {
	for i := range value {
		value[i] = 0
	}
}
