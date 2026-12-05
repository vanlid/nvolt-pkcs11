//go:build pkcs11 || tpm_static

package cli

import (
	"os"
	"strings"
	"testing"
)

func TestRevealPINFromEnvWhenNotInteractive(t *testing.T) {
	old := revealIsInteractive
	t.Cleanup(func() { revealIsInteractive = old })
	revealIsInteractive = func() bool { return false }
	t.Setenv("NVOLT_PKCS11_PIN", "")
	if _, ok := revealPIN("t"); ok {
		t.Fatal("no PIN must skip the reveal")
	}
	t.Setenv("NVOLT_PKCS11_PIN", "1234")
	if p, ok := revealPIN("t"); !ok || p != "1234" {
		t.Fatalf("got %q %v", p, ok)
	}
}

// A key type the TPM table refuses is refused before the module is opened:
// no store directory appears (rc2 PC finding c).
func TestGenerateP521OnTPMLeavesNoStore(t *testing.T) {
	dir := t.TempDir() + "/store"
	t.Setenv("WOLFPKCS11_TOKEN_PATH", dir)
	t.Setenv("NVOLT_CONFIG", t.TempDir())
	err := runPKCS11Generate("embedded", "wolfPKCS11", "", "", "p521", "env")
	if err == nil || !strings.Contains(err.Error(), "P-521") {
		t.Fatalf("want a P-521 refusal, got %v", err)
	}
	if _, serr := os.Stat(dir); !os.IsNotExist(serr) {
		t.Fatalf("store path was created: %v", serr)
	}
}
