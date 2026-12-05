//go:build pkcs11

package pkcs11

import (
	"os"
	"strings"
	"testing"
)

// TestOpenRefusesRealModulesInTests: a test binary never dlopens the
// installed OpenSC/ykcs11 (a YubiKey PIN attempt burns PIV tries); the
// refusal comes before dlopen, whether or not the file exists.
func TestOpenRefusesRealModulesInTests(t *testing.T) {
	if os.Getenv("NVOLT_TEST_BINARY") == "" {
		t.Fatal("testhome.Main did not set the test-binary marker")
	}
	t.Setenv("NVOLT_TEST_REAL_PKCS11", "")
	for _, p := range []string{"/opt/homebrew/lib/opensc-pkcs11.so", "/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so",
		"/usr/local/lib/libykcs11.dylib", "opensc-pkcs11.so"} {
		if _, err := Open(p); err == nil || !strings.Contains(err.Error(), "test guard") {
			t.Errorf("Open(%s): %v, want the test-guard refusal", p, err)
		}
	}
}

// TestOpenRefusesBuiltinModuleInTests: the built-in wolfPKCS11-TPM module
// (the real TPM and token store on a developer machine) needs the explicit
// NVOLT_TEST_BUILTIN_MODULE=1 opt-in in a test binary.
func TestOpenRefusesBuiltinModuleInTests(t *testing.T) {
	t.Setenv("NVOLT_TEST_BUILTIN_MODULE", "")
	t.Setenv("NVOLT_TEST_REAL_PKCS11", "")
	if _, err := Open(embeddedModuleSentinel); err == nil || !strings.Contains(err.Error(), "NVOLT_TEST_BUILTIN_MODULE") {
		t.Fatalf("Open(embedded) in a test: %v, want the test-guard refusal", err)
	}
}
