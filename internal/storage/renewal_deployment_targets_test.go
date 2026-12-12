package storage

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/hwyc888/sslmanger/internal/domain"
)

func TestRenewalPolicyPersistsMultipleDeploymentTargets(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "renewal-targets.db"))
	if err != nil { t.Fatal(err) }
	defer store.Close()
	now := time.Now().UTC()
	for _, agent := range []domain.Agent{
		{ID: "linux-1", Name: "nginx-01", OS: "linux", Arch: "amd64", LastSeen: now, CreatedAt: now},
		{ID: "windows-1", Name: "iis-01", OS: "windows", Arch: "amd64", LastSeen: now, CreatedAt: now},
	} {
		if err := store.CreateAgent(agent); err != nil { t.Fatal(err) }
	}
	cert := domain.ManagedCertificate{
		ID: "renew-targets", Domains: []string{"example.com"}, CA: "letsencrypt",
		Challenge: "http-01", Subject: "CN=example.com", Issuer: "Example CA",
		SerialNumber: "1", FingerprintSHA256: "AABB", NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(20*24*time.Hour), Status: "active", LastIssuedAt: now,
		CreatedAt: now, UpdatedAt: now, CertificatePEM: []byte("certificate"),
		IssuerPEM: []byte("issuer"), PrivateKeyEncrypted: []byte("encrypted-key"), DNSCredentialEncrypted: []byte{},
	}
	if err := store.SaveManagedCertificate(cert); err != nil { t.Fatal(err) }
	targets := []domain.DeploymentTarget{
		{Kind: "nginx", AgentID: "linux-1", ServerName: "www.example.com", HTTPSPort: 443, VerifyAddress: "127.0.0.1", VerifyPort: 443},
		{Kind: "iis", AgentID: "windows-1", SiteName: "Default Web Site", ServerName: "api.example.com", HTTPSPort: 8443, VerifyAddress: "127.0.0.1", VerifyPort: 8443},
	}
	if err := store.SaveRenewalPolicy(domain.RenewalPolicy{CertificateID: cert.ID, Enabled: true, RenewBeforeDays: 30, AutoDeploy: true, DeploymentTargets: targets}); err != nil { t.Fatal(err) }
	policies, err := store.GetRenewalPolicies()
	if err != nil { t.Fatal(err) }
	if len(policies) != 1 || !policies[0].AutoDeploy || len(policies[0].DeploymentTargets) != 2 { t.Fatalf("expected two persisted deployment targets: %#v", policies) }
	if policies[0].DeploymentTargets[0].Kind != "nginx" || policies[0].DeploymentTargets[1].Kind != "iis" ||
		policies[0].DeploymentTargets[1].SiteName != "Default Web Site" || policies[0].DeploymentTargets[1].HTTPSPort != 8443 {
		t.Fatalf("deployment target order or IIS fields changed: %#v", policies[0].DeploymentTargets)
	}
	if err := store.SaveRenewalPolicy(domain.RenewalPolicy{CertificateID: cert.ID, Enabled: true, RenewBeforeDays: 30, AutoDeploy: true, DeploymentTargets: targets[:1]}); err != nil { t.Fatal(err) }
	loaded, err := store.GetRenewalDeploymentTargets(cert.ID)
	if err != nil { t.Fatal(err) }
	if len(loaded) != 1 || loaded[0].Kind != "nginx" { t.Fatalf("saving policy must replace old targets transactionally: %#v", loaded) }
}
