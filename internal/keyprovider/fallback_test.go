package keyprovider

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/types"
)

// assertPKCS11Fallback: a PKCS#11 (TPM/YubiKey PIV) machine has no
// ~/.nvolt/private_key.pem, so its sealer errors must not suggest
// --sealer software; they say it stays v1 or can use a YubiKey/other machine.
func assertPKCS11Fallback(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("want an error")
	}
	msg := err.Error()
	for _, want := range []string{"no TPM fallback yet", "TPM2 seal is not built", "stays v1",
		"vault policy at v1", "--sealer fido2", "another machine"} {
		if !strings.Contains(msg, want) {
			t.Errorf("err %q lacks %q", msg, want)
		}
	}
	if strings.Contains(msg, "--sealer software") {
		t.Errorf("err %q suggests --sealer software to a PKCS#11 machine", msg)
	}
}

func TestFallbackErrorBySource(t *testing.T) {
	base := &fallbackError{reason: "fido2 sealer is unavailable"}
	if got := base.Error(); got != "fido2 sealer is unavailable; "+suggestSoftware {
		t.Fatalf("software fallback = %q", got)
	}
	pk := withKeySourceFallback(base, &types.KeySource{Source: sourcePKCS11})
	assertPKCS11Fallback(t, pk)
	if base.pkcs11 {
		t.Fatal("withKeySourceFallback mutated the shared error")
	}
	if !strings.Contains(pk.Error(), "fido2 sealer is unavailable") {
		t.Fatalf("reason lost: %q", pk)
	}
	for _, src := range []*types.KeySource{nil, {}, {Source: types.KeySourceSecureEnclave}} {
		if err := withKeySourceFallback(base, src); err.Error() != base.Error() {
			t.Fatalf("%+v: %q", src, err)
		}
	}
	other := errors.New("boom")
	if withKeySourceFallback(other, &types.KeySource{Source: sourcePKCS11}) != other {
		t.Fatal("other errors must pass through unchanged")
	}
}

// TestSealerForFIDO2FailureOnPKCS11Machine: a fido2 sealer that cannot be
// built (Windows-only, old WebAuthn) on a PKCS#11 machine must not send the
// user to --sealer software.
func TestSealerForFIDO2FailureOnPKCS11Machine(t *testing.T) {
	old := newFIDO2SealerFn
	t.Cleanup(func() { newFIDO2SealerFn = old })
	newFIDO2SealerFn = func(string) (seal.Sealer, error) {
		return nil, &fallbackError{reason: "fido2 sealer is Windows-only in this release"}
	}
	_, err := SealerFor("m", &types.KeySource{Source: sourcePKCS11, Module: "opensc-pkcs11.dll", PQSealer: SealerFIDO2})
	assertPKCS11Fallback(t, err)
	_, err = SealerFor("m", &types.KeySource{PQSealer: SealerFIDO2})
	if err == nil || !strings.Contains(err.Error(), "--sealer software") {
		t.Fatalf("software machine: want the --sealer software suggestion, got %v", err)
	}
}

// TestSealerForSoftwareOnPKCS11Machine: --sealer software on a PKCS#11
// machine without private_key.pem explains why instead of a bare read error.
func TestSealerForSoftwareOnPKCS11Machine(t *testing.T) {
	mi, _ := newSoftwareMachine(t)
	hp, _ := vault.GetHomePaths()
	if err := os.Remove(hp.PrivateKey); err != nil {
		t.Fatal(err)
	}
	_, err := SealerFor(mi.ID, &types.KeySource{Source: sourcePKCS11, PQSealer: SealerSoftware})
	assertPKCS11Fallback(t, err)
	if !strings.Contains(err.Error(), "private_key.pem") {
		t.Fatalf("err %q does not say what is missing", err)
	}
}
