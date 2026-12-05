//go:build darwin

package keyprovider

import (
	"testing"

	"github.com/iluxav/nvolt/pkg/core/seal"
)

// rc2 item 26: machine forget's keychain part on the fake security tool.
func TestKeychainForgetFake(t *testing.T) {
	k, _ := newFakeKeychain(t, "ok")
	if ok, err := k.exists(); err != nil || ok {
		t.Fatalf("exists before seal = %v, %v", ok, err)
	}
	if _, err := seal.SealSeed(k, testSeed()); err != nil {
		t.Fatal(err)
	}
	if ok, err := k.exists(); err != nil || !ok {
		t.Fatalf("exists after seal = %v, %v", ok, err)
	}
	if err := k.deleteChecked(); err != nil {
		t.Fatalf("deleteChecked: %v", err)
	}
	if ok, err := k.exists(); err != nil || ok {
		t.Fatalf("exists after delete = %v, %v", ok, err)
	}
	// Deleting again (item gone) is not an error.
	if err := k.deleteChecked(); err != nil {
		t.Fatalf("second deleteChecked: %v", err)
	}
}

func TestKeychainForgetLockedIsAnError(t *testing.T) {
	k, _ := newFakeKeychain(t, "locked36")
	if _, err := k.exists(); err != ErrKeychainLocked {
		t.Fatalf("exists on a locked keychain = %v, want ErrKeychainLocked", err)
	}
}
