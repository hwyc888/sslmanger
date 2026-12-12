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
	_, err = s.db.Exec(`INSERT INTO managed_certificates(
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
	return err
}

func (s *Store) GetManagedCertificate(id string) (domain.ManagedCertificate, error) {
	var cert domain.ManagedCertificate
	var domains, notBefore, notAfter, issued, created, updated string
	err := s.db.QueryRow(`SELECT id,domains_json,ca,email,challenge,dns_provider,subject,issuer,serial_number,
fingerprint_sha256,not_before,not_after,status,last_issued_at,created_at,updated_at,certificate_pem,issuer_pem,
private_key_encrypted,dns_credential_encrypted FROM managed_certificates WHERE id=?`, id).Scan(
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
