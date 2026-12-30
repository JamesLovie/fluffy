package secret

import (
	"os"
	"testing"
)

// TestRealKeychain saves and deletes a test entry in the macOS Keychain.
func TestRealKeychain(t *testing.T) {
	if os.Getenv("FLUFFY_TEST_KEYCHAIN") != "1" {
		t.Skip("set FLUFFY_TEST_KEYCHAIN=1 on a Mac")
	}
	const name = "fluffy-self-test"
	want := `te"st\key-123`
	if err := keychainSet(name, want); err != nil {
		t.Fatal(err)
	}
	if v, err := keychainGet(name); err != nil || v.Reveal() != want {
		t.Errorf("read back a different key: %v", err)
	}
	if err := keychainDelete(name); err != nil {
		t.Fatal(err)
	}
	if _, err := keychainGet(name); err != ErrNotFound {
		t.Errorf("still there: %v", err)
	}
}
