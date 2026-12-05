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
