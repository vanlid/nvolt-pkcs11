package testguard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPKCS11ModuleError(t *testing.T) {
	for _, e := range append(testModuleEnvs, RealPKCS11Env, homeGuardEnv) {
		t.Setenv(e, "")
	}
	t.Setenv(MarkerEnv, "")
	if PKCS11ModuleError("/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so") != nil {
		t.Fatal("outside a test binary every module is allowed")
	}
	t.Setenv(MarkerEnv, "1")
	tmp := t.TempDir()
	soft := filepath.Join(tmp, "libsofthsm2.so")
	os.WriteFile(soft, nil, 0o644)
	copyMod := filepath.Join(tmp, "module.bin")
	os.WriteFile(copyMod, nil, 0o644)
	for _, refused := range []string{
		"/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so", "/opt/homebrew/lib/opensc-pkcs11.so",
		"/usr/local/lib/libykcs11.dylib", "/usr/lib/x86_64-linux-gnu/p11-kit-proxy.so",
		`C:\Windows\System32\opensc-pkcs11.dll`, "opensc-pkcs11.so", "/usr/lib/pkcs11/some-hsm.so",
		filepath.Join(tmp, "opensc-pkcs11.so"),
	} {
		err := PKCS11ModuleError(refused)
		if err == nil || !strings.Contains(err.Error(), "NVOLT_TEST_PKCS11_MODULE") || !strings.Contains(err.Error(), RealPKCS11Env) {
			t.Errorf("%s: %v, want the test-guard refusal", refused, err)
		}
	}
	for _, ok := range []string{soft, copyMod, "/usr/lib/softhsm/libsofthsm2.so"} {
		if err := PKCS11ModuleError(ok); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	t.Setenv("NVOLT_TEST_PKCS11_MODULE", "/usr/lib/pkcs11/some-hsm.so")
	if err := PKCS11ModuleError("/usr/lib/pkcs11/some-hsm.so"); err != nil {
		t.Errorf("module named by NVOLT_TEST_PKCS11_MODULE refused: %v", err)
	}
	t.Setenv(RealPKCS11Env, "1")
	if err := PKCS11ModuleError("/usr/local/lib/libykcs11.dylib"); err != nil {
		t.Errorf("explicit opt-in refused: %v", err)
	}
}

func TestRealFIDO2Allowed(t *testing.T) {
	t.Setenv(homeGuardEnv, "")
	t.Setenv(RealFIDO2Env, "")
	t.Setenv(MarkerEnv, "")
	if !RealFIDO2Allowed() {
		t.Fatal("outside tests FIDO2 must be allowed")
	}
	t.Setenv(MarkerEnv, "1")
	if RealFIDO2Allowed() {
		t.Fatal("test binary: FIDO2 must be refused")
	}
	t.Setenv(RealFIDO2Env, "1")
	if !RealFIDO2Allowed() {
		t.Fatal("NVOLT_TEST_REAL_FIDO2=1 must allow")
	}
	t.Setenv(RealFIDO2Env, "")
	t.Setenv(MarkerEnv, "")
	t.Setenv(homeGuardEnv, "/tmp/guard")
	if RealFIDO2Allowed() {
		t.Fatal("a child of a test (NVOLT_TESTHOME_GUARD) must be refused")
	}
}
