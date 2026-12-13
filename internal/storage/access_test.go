package storage

import (
	"database/sql"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/hwyc888/sslmanger/internal/domain"
)

func TestAccessTokenLifecycleAndAudit(t *testing.T) {
	store,err:=Open(filepath.Join(t.TempDir(),"access.db"))
	if err!=nil{t.Fatal(err)}
	defer store.Close()
	now:=time.Now().UTC().Truncate(time.Second)
	expires:=now.Add(time.Hour)
	item:=domain.AccessToken{ID:"token-1",Name:"Read-only auditor",Role:"viewer",CreatedAt:now,ExpiresAt:&expires}
	if err=store.CreateAccessToken(item,"hash-1");err!=nil{t.Fatal(err)}
	got,err:=store.AuthenticateAccessToken("hash-1",now)
	if err!=nil{t.Fatal(err)}
	if got.Role!="viewer"||got.ID!=item.ID{t.Fatalf("unexpected access token: %#v",got)}
	items,err:=store.ListAccessTokens()
	if err!=nil{t.Fatal(err)}
	if len(items)!=1||items[0].Name!=item.Name{t.Fatalf("unexpected token list: %#v",items)}
	if err=store.WriteAudit("admin","token.create",item.ID,"success",now);err!=nil{t.Fatal(err)}
	logs,err:=store.ListAuditLogs(10)
	if err!=nil{t.Fatal(err)}
	if len(logs)!=1||logs[0].Action!="token.create"{t.Fatalf("unexpected audit log: %#v",logs)}
	revoked,err:=store.RevokeAccessToken(item.ID,now.Add(time.Minute))
	if err!=nil||!revoked{t.Fatalf("revoke: %v %v",revoked,err)}
	if _,err=store.AuthenticateAccessToken("hash-1",now.Add(2*time.Minute));err==nil{t.Fatal("revoked token must not authenticate")}
}

func TestAccessTokenResourceScopesPersistAndAuthenticate(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "scoped-access.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Now().UTC()
	if err := store.CreateAgent(domain.Agent{ID: "agent-a", Name: "Agent A", OS: "linux", Arch: "amd64", LastSeen: now, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateAccessToken(domain.AccessToken{
		ID: "scoped-token", Name: "Scoped Operator", Role: "operator",
		AgentIDs: []string{"agent-a"}, CertificateIDs: []string{"cert-a"}, DomainIDs: []string{"domain-a"}, Scoped: true, CreatedAt: now,
	}, "scoped-hash"); err != nil {
		t.Fatal(err)
	}
	got, err := store.AuthenticateAccessToken("scoped-hash", now)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Scoped || !reflect.DeepEqual(got.AgentIDs, []string{"agent-a"}) || !reflect.DeepEqual(got.CertificateIDs, []string{"cert-a"}) || !reflect.DeepEqual(got.DomainIDs, []string{"domain-a"}) {
		t.Fatalf("resource scopes did not persist: %#v", got)
	}
	items, err := store.ListAccessTokens()
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || !items[0].Scoped || !reflect.DeepEqual(items[0].AgentIDs, got.AgentIDs) || !reflect.DeepEqual(items[0].CertificateIDs, got.CertificateIDs) || !reflect.DeepEqual(items[0].DomainIDs, got.DomainIDs) {
		t.Fatalf("listed token scopes differ: %#v", items)
	}
}


func TestAccessTokenScopeMigrationAddsDomainTypeAndPreservesExistingScopes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy-scopes.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	nowText := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = db.Exec("CREATE TABLE access_tokens (id TEXT PRIMARY KEY, name TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('operator','viewer')), token_hash TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL, expires_at TEXT NOT NULL DEFAULT '', last_used_at TEXT NOT NULL DEFAULT '', revoked_at TEXT NOT NULL DEFAULT '')")
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec("CREATE TABLE access_token_scopes (token_id TEXT NOT NULL REFERENCES access_tokens(id) ON DELETE CASCADE, scope_type TEXT NOT NULL CHECK(scope_type IN ('agent','certificate')), resource_id TEXT NOT NULL, PRIMARY KEY(token_id,scope_type,resource_id))")
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec("INSERT INTO access_tokens(id,name,role,token_hash,created_at,expires_at,last_used_at,revoked_at) VALUES(?,?,?,?,?,?,?,?)", "legacy-token", "Legacy", "operator", "legacy-hash", nowText, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, scope := range []struct{ kind, id string }{{"agent", "agent-legacy"}, {"certificate", "cert-legacy"}} {
		if _, err := db.Exec("INSERT INTO access_token_scopes(token_id,scope_type,resource_id) VALUES(?,?,?)", "legacy-token", scope.kind, scope.id); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	now := time.Now().UTC()
	legacy, err := store.AuthenticateAccessToken("legacy-hash", now)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(legacy.AgentIDs, []string{"agent-legacy"}) || !reflect.DeepEqual(legacy.CertificateIDs, []string{"cert-legacy"}) {
		t.Fatalf("migration lost existing scopes: %#v", legacy)
	}
	if err := store.CreateAccessToken(domain.AccessToken{
		ID: "domain-token", Name: "Domain Viewer", Role: "viewer", DomainIDs: []string{"domain-a"}, CreatedAt: now,
	}, "domain-hash"); err != nil {
		t.Fatal(err)
	}
	got, err := store.AuthenticateAccessToken("domain-hash", now)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Scoped || !reflect.DeepEqual(got.DomainIDs, []string{"domain-a"}) {
		t.Fatalf("domain scope did not persist after migration: %#v", got)
	}
}
