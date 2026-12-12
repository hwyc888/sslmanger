package storage

import (
	"database/sql"
	"encoding/json"
	"time"

	"github.com/hwyc888/sslmanger/internal/domain"
)

func (s *Store) GetACMEAccount(caURL, email string) (domain.ACMEAccount, error) {
	var account domain.ACMEAccount
	var updated string
	err := s.db.QueryRow(`SELECT ca_url,email,private_key_encrypted,registration_json,updated_at FROM acme_accounts WHERE ca_url=? AND email=?`, caURL, email).
		Scan(&account.CAURL, &account.Email, &account.PrivateKeyEncrypted, &account.RegistrationJSON, &updated)
	if err != nil {
		return account, err
	}
	account.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
	return account, nil
}

func (s *Store) SaveACMEAccount(account domain.ACMEAccount) error {
	_, err := s.db.Exec(`INSERT INTO acme_accounts(id,ca_url,email,private_key_encrypted,registration_json,updated_at)
VALUES(lower(hex(randomblob(16))),?,?,?,?,?)
ON CONFLICT(ca_url,email) DO UPDATE SET private_key_encrypted=excluded.private_key_encrypted,
registration_json=excluded.registration_json,updated_at=excluded.updated_at`,
		account.CAURL, account.Email, account.PrivateKeyEncrypted, account.RegistrationJSON, account.UpdatedAt.UTC().Format(time.RFC3339Nano))
	return err
}

func (s *Store) SaveManagedCertificate(cert domain.ManagedCertificate) error {
	domains, err := json.Marshal(cert.Domains)
	if err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	current, currentErr := scanManagedCertificate(tx.QueryRow(`SELECT id,domains_json,ca,email,challenge,dns_provider,subject,issuer,serial_number,
fingerprint_sha256,not_before,not_after,status,last_issued_at,created_at,updated_at,certificate_pem,issuer_pem,
private_key_encrypted,dns_credential_encrypted FROM managed_certificates WHERE id=?`, cert.ID))
	if currentErr == nil {
		snapshot, marshalErr := json.Marshal(current)
		if marshalErr != nil {
			return marshalErr
		}
		var nextVersion int
		if err = tx.QueryRow("SELECT COALESCE(MAX(version_number),0)+1 FROM managed_certificate_versions WHERE certificate_id=?", cert.ID).Scan(&nextVersion); err != nil {
			return err
		}
		certificatePEM := current.CertificatePEM
		issuerPEM := current.IssuerPEM
		privateKeyEncrypted := current.PrivateKeyEncrypted
		dnsCredentialEncrypted := current.DNSCredentialEncrypted
		if certificatePEM == nil {
			certificatePEM = []byte{}
		}
		if issuerPEM == nil {
			issuerPEM = []byte{}
		}
		if privateKeyEncrypted == nil {
			privateKeyEncrypted = []byte{}
		}
		if dnsCredentialEncrypted == nil {
			dnsCredentialEncrypted = []byte{}
		}
		_, err = tx.Exec(`INSERT INTO managed_certificate_versions(
 id,certificate_id,version_number,snapshot_json,certificate_pem,issuer_pem,
 private_key_encrypted,dns_credential_encrypted,replaced_at)
VALUES(lower(hex(randomblob(16))),?,?,?,?,?,?,?,?)`,
			cert.ID, nextVersion, string(snapshot), certificatePEM, issuerPEM,
			privateKeyEncrypted, dnsCredentialEncrypted, time.Now().UTC().Format(time.RFC3339Nano))
		if err != nil {
			return err
		}
	} else if currentErr != sql.ErrNoRows {
		return currentErr
	}

	_, err = tx.Exec(`INSERT INTO managed_certificates(
 id,domains_json,ca,email,challenge,dns_provider,subject,issuer,serial_number,fingerprint_sha256,
 not_before,not_after,status,last_issued_at,created_at,updated_at,certificate_pem,issuer_pem,
 private_key_encrypted,dns_credential_encrypted)
VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
ON CONFLICT(id) DO UPDATE SET domains_json=excluded.domains_json,ca=excluded.ca,email=excluded.email,
 challenge=excluded.challenge,dns_provider=excluded.dns_provider,subject=excluded.subject,issuer=excluded.issuer,
 serial_number=excluded.serial_number,fingerprint_sha256=excluded.fingerprint_sha256,not_before=excluded.not_before,
 not_after=excluded.not_after,status=excluded.status,last_issued_at=excluded.last_issued_at,
 updated_at=excluded.updated_at,certificate_pem=excluded.certificate_pem,issuer_pem=excluded.issuer_pem,
 private_key_encrypted=excluded.private_key_encrypted,dns_credential_encrypted=excluded.dns_credential_encrypted`,
		cert.ID, string(domains), cert.CA, cert.Email, cert.Challenge, cert.DNSProvider, cert.Subject, cert.Issuer,
		cert.SerialNumber, cert.FingerprintSHA256, cert.NotBefore.UTC().Format(time.RFC3339Nano),
		cert.NotAfter.UTC().Format(time.RFC3339Nano), cert.Status, cert.LastIssuedAt.UTC().Format(time.RFC3339Nano),
		cert.CreatedAt.UTC().Format(time.RFC3339Nano), cert.UpdatedAt.UTC().Format(time.RFC3339Nano), cert.CertificatePEM,
		cert.IssuerPEM, cert.PrivateKeyEncrypted, cert.DNSCredentialEncrypted)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) GetManagedCertificate(id string) (domain.ManagedCertificate, error) {
	return scanManagedCertificate(s.db.QueryRow(`SELECT id,domains_json,ca,email,challenge,dns_provider,subject,issuer,serial_number,
fingerprint_sha256,not_before,not_after,status,last_issued_at,created_at,updated_at,certificate_pem,issuer_pem,
private_key_encrypted,dns_credential_encrypted FROM managed_certificates WHERE id=?`, id))
}

func scanManagedCertificate(row interface{ Scan(...any) error }) (domain.ManagedCertificate, error) {
	var cert domain.ManagedCertificate
	var domains, notBefore, notAfter, issued, created, updated string
	err := row.Scan(
		&cert.ID, &domains, &cert.CA, &cert.Email, &cert.Challenge, &cert.DNSProvider, &cert.Subject, &cert.Issuer,
		&cert.SerialNumber, &cert.FingerprintSHA256, &notBefore, &notAfter, &cert.Status, &issued, &created, &updated,
		&cert.CertificatePEM, &cert.IssuerPEM, &cert.PrivateKeyEncrypted, &cert.DNSCredentialEncrypted)
	if err != nil {
		return cert, err
	}
	if err = json.Unmarshal([]byte(domains), &cert.Domains); err != nil {
		return cert, err
	}
	cert.NotBefore, _ = time.Parse(time.RFC3339Nano, notBefore)
	cert.NotAfter, _ = time.Parse(time.RFC3339Nano, notAfter)
	cert.LastIssuedAt, _ = time.Parse(time.RFC3339Nano, issued)
	cert.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	cert.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
	return cert, nil
}

func (s *Store) ListManagedCertificateVersions(certificateID string) ([]domain.ManagedCertificateVersion, error) {
	rows, err := s.db.Query(`SELECT id,version_number,snapshot_json,replaced_at
FROM managed_certificate_versions WHERE certificate_id=? ORDER BY version_number DESC`, certificateID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]domain.ManagedCertificateVersion, 0)
	for rows.Next() {
		var id, snapshotJSON, replacedAt string
		var version int
		if err = rows.Scan(&id, &version, &snapshotJSON, &replacedAt); err != nil {
			return nil, err
		}
		var cert domain.ManagedCertificate
		if err = json.Unmarshal([]byte(snapshotJSON), &cert); err != nil {
			return nil, err
		}
		replaced, parseErr := time.Parse(time.RFC3339Nano, replacedAt)
		if parseErr != nil {
			return nil, parseErr
		}
		items = append(items, domain.ManagedCertificateVersion{
			ID: id, CertificateID: certificateID, Version: version, Domains: cert.Domains,
			CA: cert.CA, Email: cert.Email, Challenge: cert.Challenge, DNSProvider: cert.DNSProvider,
			Subject: cert.Subject, Issuer: cert.Issuer, SerialNumber: cert.SerialNumber,
			FingerprintSHA256: cert.FingerprintSHA256, NotBefore: cert.NotBefore, NotAfter: cert.NotAfter,
			Status: cert.Status, LastIssuedAt: cert.LastIssuedAt, CreatedAt: cert.CreatedAt,
			UpdatedAt: cert.UpdatedAt, ReplacedAt: replaced,
		})
	}
	return items, rows.Err()
}

func (s *Store) ListManagedCertificates() ([]domain.ManagedCertificate, error) {
	rows, err := s.db.Query(`SELECT id FROM managed_certificates ORDER BY not_after ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := make([]string, 0)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if err = rows.Close(); err != nil {
		return nil, err
	}
	items := make([]domain.ManagedCertificate, 0, len(ids))
	for _, id := range ids {
		item, getErr := s.GetManagedCertificate(id)
		if getErr != nil {
			if getErr == sql.ErrNoRows {
				continue
			}
			return nil, getErr
		}
		items = append(items, item)
	}
	return items, nil
}

func (s *Store) ListACMEAccounts() ([]domain.ACMEAccount, error) {
	rows, err := s.db.Query(`SELECT id,ca_url,email,private_key_encrypted,registration_json,updated_at FROM acme_accounts ORDER BY ca_url,email`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]domain.ACMEAccount, 0)
	for rows.Next() {
		var account domain.ACMEAccount
		var updated string
		if err := rows.Scan(&account.ID, &account.CAURL, &account.Email, &account.PrivateKeyEncrypted, &account.RegistrationJSON, &updated); err != nil {
			return nil, err
		}
		account.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
		items = append(items, account)
	}
	return items, rows.Err()
}

type ManagedCertificateVersionSecrets struct {
	CertificateID          string
	PrivateKeyEncrypted    []byte
	DNSCredentialEncrypted []byte
}

func (s *Store) ListManagedCertificateVersionSecrets() ([]ManagedCertificateVersionSecrets, error) {
	rows, err := s.db.Query(`SELECT certificate_id,private_key_encrypted,dns_credential_encrypted FROM managed_certificate_versions ORDER BY certificate_id,version_number`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ManagedCertificateVersionSecrets, 0)
	for rows.Next() {
		var item ManagedCertificateVersionSecrets
		if err := rows.Scan(&item.CertificateID, &item.PrivateKeyEncrypted, &item.DNSCredentialEncrypted); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *Store) ListACMEAccounts() ([]domain.ACMEAccount, error) {
	rows, err := s.db.Query(`SELECT id,ca_url,email,private_key_encrypted,registration_json,updated_at FROM acme_accounts ORDER BY ca_url,email`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]domain.ACMEAccount, 0)
	for rows.Next() {
		var account domain.ACMEAccount
		var updated string
		if err := rows.Scan(&account.ID, &account.CAURL, &account.Email, &account.PrivateKeyEncrypted, &account.RegistrationJSON, &updated); err != nil {
			return nil, err
		}
		account.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
		items = append(items, account)
	}
	return items, rows.Err()
}

type ManagedCertificateVersionSecrets struct {
	CertificateID          string
	PrivateKeyEncrypted    []byte
	DNSCredentialEncrypted []byte
}

func (s *Store) ListManagedCertificateVersionSecrets() ([]ManagedCertificateVersionSecrets, error) {
	rows, err := s.db.Query(`SELECT certificate_id,private_key_encrypted,dns_credential_encrypted FROM managed_certificate_versions ORDER BY certificate_id,version_number`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ManagedCertificateVersionSecrets, 0)
	for rows.Next() {
		var item ManagedCertificateVersionSecrets
		if err := rows.Scan(&item.CertificateID, &item.PrivateKeyEncrypted, &item.DNSCredentialEncrypted); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}
