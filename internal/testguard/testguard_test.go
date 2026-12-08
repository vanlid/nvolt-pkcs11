package testguard

import (
	"os"
	"path/filepath"
	"runtime"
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
	write := func(name, content string) string {
		p := filepath.Join(tmp, name)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	link := func(name, target string) string {
		p := filepath.Join(tmp, name)
		if err := os.Symlink(target, p); err != nil {
			t.Skipf("symlink: %v", err)
		}
		return p
	}
	opensc := write("opensc-pkcs11.so", "stands in for the real OpenSC")
	testMod := write("module.bin", "stands in for the swtpm module")
	for _, refused := range []string{
		"/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so", "/opt/homebrew/lib/opensc-pkcs11.so",
		"/usr/local/lib/libykcs11.dylib", "/usr/lib/x86_64-linux-gnu/p11-kit-proxy.so",
		`C:\Windows\System32\opensc-pkcs11.dll`, "opensc-pkcs11.so", "/usr/lib/pkcs11/some-hsm.so",
		opensc,
		link("mod.so", opensc),         // symlink to OpenSC, harmless name
		link("libsofthsm2.so", opensc), // symlink to OpenSC named like SoftHSM
		write("libsofthsm2-copy.so", "renamed copy of OpenSC"),        // a SoftHSM-named file in temp
		write("copy-of-module.bin", "stands in for the swtpm module"), // copy, not the env module
		testMod, // in temp, but no env names it yet
	} {
		err := PKCS11ModuleError(refused)
		if err == nil || !strings.Contains(err.Error(), "NVOLT_TEST_PKCS11_MODULE") || !strings.Contains(err.Error(), RealPKCS11Env) {
			t.Errorf("%s: %v, want the test-guard refusal", refused, err)
		}
	}
	// An installed SoftHSM must be an absolute path on this OS (on Windows
	// "/usr/lib/..." has no drive and is not absolute): the SoftHSM2 for
	// Windows installer's default path there.
	installedSoftHSM := "/usr/lib/softhsm/libsofthsm2.so"
	if runtime.GOOS == "windows" {
		installedSoftHSM = `C:\SoftHSM2\lib\softhsm2-x64.dll`
	}
	if err := PKCS11ModuleError(installedSoftHSM); err != nil {
		t.Errorf("installed SoftHSM refused: %v", err)
	}
	// A module named by a test variable: itself, a symlink and a hard link
	// to it are allowed; a copy is not.
	t.Setenv("NVOLT_SWTPM_MODULE", testMod)
	hard := filepath.Join(tmp, "hard.bin")
	if err := os.Link(testMod, hard); err != nil {
		t.Fatal(err)
	}
	for _, ok := range []string{testMod, link("mod-link.bin", testMod), hard} {
		if err := PKCS11ModuleError(ok); err != nil {
			t.Errorf("%s (the NVOLT_SWTPM_MODULE file) refused: %v", ok, err)
		}
	}
	if err := PKCS11ModuleError(filepath.Join(tmp, "copy-of-module.bin")); err == nil {
		t.Error("a copy of the test module was allowed")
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

func TestBuiltinModuleError(t *testing.T) {
	t.Setenv(homeGuardEnv, "")
	t.Setenv(BuiltinModuleEnv, "")
	t.Setenv(RealPKCS11Env, "")
	t.Setenv(MarkerEnv, "")
	if err := BuiltinModuleError(); err != nil {
		t.Fatalf("outside tests: %v", err)
	}
	t.Setenv(MarkerEnv, "1")
	if err := BuiltinModuleError(); err == nil || !strings.Contains(err.Error(), BuiltinModuleEnv) {
		t.Fatalf("test binary without opt-in: %v", err)
	}
	t.Setenv(BuiltinModuleEnv, "1")
	if err := BuiltinModuleError(); err != nil {
		t.Fatalf("with %s=1: %v", BuiltinModuleEnv, err)
	}
}
