package hsmtest

import (
	"os"
	"testing"
)

// SwtpmEnabled reports whether the swtpm-backed TPM integration tests should
// run (NVOLT_TEST_SWTPM set). scripts/swtpm-test.sh and the tpm-swtpm CI job
// set it after starting swtpm and building the wolfPKCS11 module for it.
func SwtpmEnabled() bool { return os.Getenv("NVOLT_TEST_SWTPM") != "" }

// Swtpm skips the calling test unless the swtpm environment is configured and
// returns the wolfPKCS11 module path for the purego loader (NVOLT_SWTPM_MODULE,
// the TPM_INTERFACE=swtpm build) and the token PIN (NVOLT_SWTPM_PIN, default
// 1234). The tpm_static build ignores the path (its module is linked in).
//
// The environment also carries WOLFPKCS11_TOKEN_PATH (the module's filesystem
// token store) and NVOLT_CONFIG, both in a throwaway directory created next to
// a throwaway swtpm state: these tests never see a real TPM or token.
func Swtpm(t testing.TB) (module, pin string) {
	t.Helper()
	if !SwtpmEnabled() {
		t.Skip("set NVOLT_TEST_SWTPM (scripts/swtpm-test.sh) to run the swtpm TPM tests")
	}
	if os.Getenv("WOLFPKCS11_TOKEN_PATH") == "" {
		t.Fatal("NVOLT_TEST_SWTPM is set but WOLFPKCS11_TOKEN_PATH is not: refusing to touch a default token store")
	}
	module = os.Getenv("NVOLT_SWTPM_MODULE")
	pin = os.Getenv("NVOLT_SWTPM_PIN")
	if pin == "" {
		pin = PIN
	}
	return module, pin
}
