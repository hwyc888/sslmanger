package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	acmesvc "github.com/hwyc888/sslmanger/internal/acme"
	"github.com/hwyc888/sslmanger/internal/domain"
	"github.com/hwyc888/sslmanger/internal/security"
	"github.com/hwyc888/sslmanger/internal/storage"
)

func TestOperatorSensitiveActionsRequireBootstrapApproval(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "approvals.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	vault, err := security.NewVault(dir)
	if err != nil {
		t.Fatal(err)
	}
	app := New(store, "bootstrap-secret", "enrollment-secret", filepath.Join(dir, "enrollment.token"), nil, false, "test")
	app.SetApprovalVault(vault)
	app.SetACMEService(acmesvc.New(store, vault, 80))

	now := time.Now().UTC()
	if err := store.CreateAccessToken(domain.AccessToken{
		ID: "operator-a", Name: "Operator A", Role: "operator", CreatedAt: now,
	}, security.TokenHash("operator-a-secret")); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateAccessToken(domain.AccessToken{
		ID: "operator-b", Name: "Operator B", Role: "operator", CreatedAt: now,
	}, security.TokenHash("operator-b-secret")); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveManagedCertificate(domain.ManagedCertificate{
		ID: "cert-a", Domains: []string{"example.com"}, CA: "letsencrypt", Email: "admin@example.com",
		Challenge: "http-01", Subject: "CN=example.com", Issuer: "Test CA", SerialNumber: "1",
		FingerprintSHA256: "fingerprint", NotBefore: now.Add(-time.Hour), NotAfter: now.Add(30 * 24 * time.Hour),
		Status: "active", LastIssuedAt: now, CreatedAt: now, UpdatedAt: now,
		CertificatePEM: []byte("certificate-pem"), IssuerPEM: []byte("issuer-pem"),
		PrivateKeyEncrypted: []byte("encrypted-key"), DNSCredentialEncrypted: []byte{},
	}); err != nil {
		t.Fatal(err)
	}

	request := func(method, path, token, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		res := httptest.NewRecorder()
		app.Handler().ServeHTTP(res, req)
		return res
	}

	policyRequest := request(http.MethodPut, "/api/v1/managed-certificates/cert-a/renewal-policy", "operator-a-secret",
		`{"enabled":true,"renewBeforeDays":30,"autoDeploy":false}`)
	if policyRequest.Code != http.StatusAccepted {
		t.Fatalf("Operator policy update status=%d body=%s", policyRequest.Code, policyRequest.Body.String())
	}
	var policyApproval struct {
		Approval domain.ApprovalRequest `json:"approval"`
	}
	if err := json.Unmarshal(policyRequest.Body.Bytes(), &policyApproval); err != nil {
		t.Fatal(err)
	}
	if policyApproval.Approval.Status != "pending" || policyApproval.Approval.Action != "renewal_policy.update" {
		t.Fatalf("unexpected policy approval response: %#v", policyApproval.Approval)
	}
	policies, err := store.GetRenewalPolicies()
	if err != nil {
		t.Fatal(err)
	}
	if len(policies) != 1 || policies[0].Enabled {
		t.Fatalf("Operator policy change executed before approval: %#v", policies)
	}

	secretRequest := request(http.MethodPost, "/api/v1/acme/issue", "operator-a-secret",
		`{"domains":["example.com"],"email":"admin@example.com","ca":"letsencrypt","challenge":"dns-01","dnsProvider":"cloudflare","dnsApiToken":"super-secret-dns-token"}`)
	if secretRequest.Code != http.StatusAccepted {
		t.Fatalf("Operator ACME request status=%d body=%s", secretRequest.Code, secretRequest.Body.String())
	}
	var secretApprovalBody struct {
		Approval domain.ApprovalRequest `json:"approval"`
	}
	if err := json.Unmarshal(secretRequest.Body.Bytes(), &secretApprovalBody); err != nil {
		t.Fatal(err)
	}
	stored, err := store.GetApprovalRequest(secretApprovalBody.Approval.ID)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(stored.PayloadEncrypted, []byte("super-secret-dns-token")) {
		t.Fatal("approval database payload contains a plaintext DNS API token")
	}
	plain, err := vault.Decrypt("approval:"+stored.ID, stored.PayloadEncrypted)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(plain, []byte("super-secret-dns-token")) {
		t.Fatal("encrypted approval payload did not preserve the action credentials")
	}

	operatorList := request(http.MethodGet, "/api/v1/approvals", "operator-a-secret", "")
	if operatorList.Code != http.StatusOK || strings.Contains(operatorList.Body.String(), "super-secret-dns-token") {
		t.Fatalf("Operator approval list status=%d body=%s", operatorList.Code, operatorList.Body.String())
	}
	var ownList struct {
		Items []domain.ApprovalRequest `json:"items"`
	}
	if err := json.Unmarshal(operatorList.Body.Bytes(), &ownList); err != nil {
		t.Fatal(err)
	}
	if len(ownList.Items) != 2 {
		t.Fatalf("requester should see its own approvals, got %d", len(ownList.Items))
	}
	otherList := request(http.MethodGet, "/api/v1/approvals", "operator-b-secret", "")
	var otherBody struct {
		Items []domain.ApprovalRequest `json:"items"`
	}
	if err := json.Unmarshal(otherList.Body.Bytes(), &otherBody); err != nil {
		t.Fatal(err)
	}
	if len(otherBody.Items) != 0 {
		t.Fatalf("Operator saw another requester's approvals: %#v", otherBody.Items)
	}
	if res := request(http.MethodPost, "/api/v1/approvals/"+policyApproval.Approval.ID+"/approve", "operator-a-secret", "{}"); res.Code != http.StatusForbidden {
		t.Fatalf("Operator approval attempt status=%d body=%s", res.Code, res.Body.String())
	}

	approved := request(http.MethodPost, "/api/v1/approvals/"+policyApproval.Approval.ID+"/approve", "bootstrap-secret", "{}")
	if approved.Code != http.StatusOK {
		t.Fatalf("Bootstrap Admin approval status=%d body=%s", approved.Code, approved.Body.String())
	}
	var approvedBody struct {
		Approval domain.ApprovalRequest `json:"approval"`
	}
	if err := json.Unmarshal(approved.Body.Bytes(), &approvedBody); err != nil {
		t.Fatal(err)
	}
	if approvedBody.Approval.Status != "approved" || approvedBody.Approval.ReviewedBy != "bootstrap-admin" {
		t.Fatalf("approval was not attributed to Bootstrap Admin: %#v", approvedBody.Approval)
	}
	policies, err = store.GetRenewalPolicies()
	if err != nil || len(policies) != 1 || !policies[0].Enabled {
		t.Fatalf("approved policy was not executed: policies=%#v err=%v", policies, err)
	}

	rejected := request(http.MethodPost, "/api/v1/approvals/"+secretApprovalBody.Approval.ID+"/reject", "bootstrap-secret", `{"comment":"Credentials need review"}`)
	if rejected.Code != http.StatusOK {
		t.Fatalf("Bootstrap Admin rejection status=%d body=%s", rejected.Code, rejected.Body.String())
	}
	var rejectedBody struct {
		Approval domain.ApprovalRequest `json:"approval"`
	}
	if err := json.Unmarshal(rejected.Body.Bytes(), &rejectedBody); err != nil {
		t.Fatal(err)
	}
	if rejectedBody.Approval.Status != "rejected" || rejectedBody.Approval.ReviewComment != "Credentials need review" {
		t.Fatalf("approval rejection was not recorded: %#v", rejectedBody.Approval)
	}
}
