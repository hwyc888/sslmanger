package security

import "testing"

func TestTokenHashAndConstantTimeEqual(t *testing.T) {
	token := "test-token-value"
	if TokenHash(token) == token {
		t.Fatal("token hash must not equal plaintext")
	}
	if !ConstantTimeEqual(token, "test-token-value") {
		t.Fatal("expected equal tokens")
	}
	if ConstantTimeEqual(token, "another-token") {
		t.Fatal("expected unequal tokens")
	}
}

func TestNewID(t *testing.T) {
	id, err := NewID()
	if err != nil {
		t.Fatal(err)
	}
	if len(id) != 36 {
		t.Fatalf("unexpected ID length: %q", id)
	}
}
