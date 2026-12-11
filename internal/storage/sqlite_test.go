package storage

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/hwyc888/sslmanger/internal/domain"
)

func TestStoreDomainAndOneTimeEnrollmentToken(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	d := domain.Domain{ID: "domain-1", Hostname: "example.com", Port: 443, SNI: "example.com", CreatedAt: time.Now().UTC()}
	if err := store.CreateDomain(d); err != nil {
		t.Fatal(err)
	}
	items, err := store.ListDomains()
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Hostname != "example.com" {
		t.Fatalf("unexpected domains: %#v", items)
	}
	if err := store.AddEnrollmentToken("token-1", "hash-1", time.Now().UTC().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	ok, err := store.ConsumeEnrollmentToken("hash-1")
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("first token consumption should succeed")
	}
	ok, err = store.ConsumeEnrollmentToken("hash-1")
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("second token consumption must fail")
	}
}
