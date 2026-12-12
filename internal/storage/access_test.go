package storage

import (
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
		AgentIDs: []string{"agent-a"}, CertificateIDs: []string{"cert-a"}, Scoped: true, CreatedAt: now,
	}, "scoped-hash"); err != nil {
		t.Fatal(err)
	}
	got, err := store.AuthenticateAccessToken("scoped-hash", now)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Scoped || !reflect.DeepEqual(got.AgentIDs, []string{"agent-a"}) || !reflect.DeepEqual(got.CertificateIDs, []string{"cert-a"}) {
		t.Fatalf("resource scopes did not persist: %#v", got)
	}
	items, err := store.ListAccessTokens()
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || !items[0].Scoped || !reflect.DeepEqual(items[0].AgentIDs, got.AgentIDs) || !reflect.DeepEqual(items[0].CertificateIDs, got.CertificateIDs) {
		t.Fatalf("listed token scopes differ: %#v", items)
	}
}
