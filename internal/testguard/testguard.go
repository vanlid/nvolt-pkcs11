// Package testguard keeps test binaries away from the user's real hardware:
// the FIDO2 security key (realFIDO2Guard in internal/keyprovider) and real
// PKCS#11 modules such as OpenSC or ykcs11 (pkcs11.Open), where a test's
// wrong PIN would burn the YubiKey's PIV PIN tries.
//
// A test binary is recognised by an environment marker that
// internal/testhome.Main sets before any test runs (every package whose
// tests can reach this code has that TestMain) and that the processes a
// test starts inherit. Deliberately NOT testing.Testing(): the release
// binary must not link package testing (user ruling, rc2 item 29). This
// package imports only the standard library's os and path/filepath.
package testguard

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// MarkerEnv is set (to "1") by internal/testhome.Main in every test binary.
const MarkerEnv = "NVOLT_TEST_BINARY"

// homeGuardEnv is internal/testhome's guard-home variable, also only ever
// set by a test binary (kept as a second marker).
const homeGuardEnv = "NVOLT_TESTHOME_GUARD"

// Opt-ins for a deliberate manual hardware test.
const (
	RealFIDO2Env  = "NVOLT_TEST_REAL_FIDO2"
	RealPKCS11Env = "NVOLT_TEST_REAL_PKCS11"
)

// InTest reports whether this process is a test binary or was started by one.
func InTest() bool { return os.Getenv(MarkerEnv) != "" || os.Getenv(homeGuardEnv) != "" }

// RealFIDO2Allowed reports whether a real FIDO2 call (Windows WebAuthn,
// libfido2) may run: always outside tests, in tests only with
// NVOLT_TEST_REAL_FIDO2=1.
func RealFIDO2Allowed() bool { return !InTest() || os.Getenv(RealFIDO2Env) == "1" }

// testModuleEnvs name the PKCS#11 modules the test scripts hand to tests
// (scripts/softhsm-test.sh, scripts/swtpm-test.sh, the CI jobs).
var testModuleEnvs = []string{
	"NVOLT_TEST_PKCS11_MODULE", "NVOLT_SWTPM_MODULE", "NVOLT_SWTPM_MODULE_OLD",
	"NVOLT_RC1_MODULE", "NVOLT_HELPER_MODULE",
}

// hardwareModuleWords mark a module that talks to real hardware tokens.
var hardwareModuleWords = []string{"opensc", "ykcs11", "yubi", "p11-kit", "p11kit"}

// PKCS11ModuleError returns nil when a process may dlopen the PKCS#11
// module at path. Outside tests everything is allowed. In a test binary
// only test modules are: a module named by one of the test env variables
// (NVOLT_TEST_PKCS11_MODULE, NVOLT_SWTPM_MODULE, ...), SoftHSM, or a file
// in the temp directory that is not a hardware module (a copy a test made);
// never the installed OpenSC/ykcs11/p11-kit or another auto-detected system
// module, unless NVOLT_TEST_REAL_PKCS11=1. The built-in (embedded) module
// is checked by the caller.
func PKCS11ModuleError(path string) error {
	if !InTest() || os.Getenv(RealPKCS11Env) == "1" || path == "" {
		return nil
	}
	for _, e := range testModuleEnvs {
		if v := os.Getenv(e); v != "" && sameFile(v, path) {
			return nil
		}
	}
	base := strings.ToLower(filepath.Base(path))
	hardware := false
	for _, w := range hardwareModuleWords {
		if strings.Contains(base, w) {
			hardware = true
		}
	}
	if !hardware && strings.Contains(base, "softhsm") {
		return nil
	}
	if !hardware && filepath.IsAbs(path) && underTemp(path) {
		return nil
	}
	return fmt.Errorf("test guard: refusing to load PKCS#11 module %q from a test binary: it may be a real token "+
		"(OpenSC/ykcs11 on a YubiKey, where a test PIN burns PIV PIN tries); tests may load only SoftHSM, the "+
		"swtpm-built module or a module named by NVOLT_TEST_PKCS11_MODULE (and the other test module variables). "+
		"Set %s=1 to opt in to a real token deliberately", path, RealPKCS11Env)
}

func sameFile(a, b string) bool {
	if filepath.Clean(a) == filepath.Clean(b) {
		return true
	}
	sa, err1 := os.Stat(a)
	sb, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(sa, sb)
}

func underTemp(p string) bool {
	tmp := os.TempDir()
	for _, root := range []string{tmp, evalOr(tmp)} {
		if rel, err := filepath.Rel(root, evalOr(p)); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true
		}
		if rel, err := filepath.Rel(root, p); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func evalOr(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return p
}
