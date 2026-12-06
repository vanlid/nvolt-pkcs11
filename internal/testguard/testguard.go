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
	// BuiltinModuleEnv lets a test binary open the built-in wolfPKCS11-TPM
	// module. scripts/swtpm-test.sh and scripts/swtpm-ci-tests.sh set it
	// (the TPM there is swtpm); tests with a fake built-in module set it
	// themselves. On a developer machine the built-in module talks to the
	// real TPM and token store.
	BuiltinModuleEnv = "NVOLT_TEST_BUILTIN_MODULE"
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
	"NVOLT_RC1_MODULE", "NVOLT_HELPER_MODULE", "NVOLT_TEST_TPM2PKCS11_MODULE",
}

// hardwareModuleWords mark a module that talks to real hardware tokens.
var hardwareModuleWords = []string{"opensc", "ykcs11", "yubi", "p11-kit", "p11kit"}

// PKCS11ModuleError returns nil when a process may dlopen the PKCS#11
// module at path. Outside tests everything is allowed. In a test binary only
// test modules are:
//
//   - the module named by one of the test env variables
//     (NVOLT_TEST_PKCS11_MODULE, NVOLT_SWTPM_MODULE, ...), compared as the
//     same file, so a symlink or hard link to it counts and a copy does not;
//   - an installed SoftHSM: the symlink-resolved file is named *softhsm* and
//     is not in the temp directory (a file there may be a renamed copy).
//
// A module whose given or symlink-resolved file name says OpenSC, ykcs11,
// YubiKey or p11-kit is refused, and so is everything else (auto-detected
// system modules, temp copies), unless NVOLT_TEST_REAL_PKCS11=1. The
// built-in (embedded) module has its own check (BuiltinModuleError).
func PKCS11ModuleError(path string) error {
	if !InTest() || os.Getenv(RealPKCS11Env) == "1" || path == "" {
		return nil
	}
	for _, e := range testModuleEnvs {
		if v := os.Getenv(e); v != "" && sameFile(v, path) {
			return nil
		}
	}
	resolved := evalOr(path)
	if !hardwareName(path) && !hardwareName(resolved) &&
		strings.Contains(strings.ToLower(filepath.Base(resolved)), "softhsm") &&
		filepath.IsAbs(resolved) && !underTemp(resolved) {
		return nil
	}
	return fmt.Errorf("test guard: refusing to load PKCS#11 module %q from a test binary: it may be a real token "+
		"(OpenSC/ykcs11 on a YubiKey, where a test PIN burns PIV PIN tries); tests may load only an installed SoftHSM, "+
		"the swtpm-built module or a module named by NVOLT_TEST_PKCS11_MODULE (and the other test module variables). "+
		"Set %s=1 to opt in to a real token deliberately", path, RealPKCS11Env)
}

// BuiltinModuleError returns nil when a process may open the built-in
// wolfPKCS11-TPM module (embedded or statically linked): always outside
// tests; in a test binary only with NVOLT_TEST_BUILTIN_MODULE=1 (or
// NVOLT_TEST_REAL_PKCS11=1), so a test never reaches the developer's real
// TPM and token store by accident.
func BuiltinModuleError() error {
	if !InTest() || os.Getenv(BuiltinModuleEnv) == "1" || os.Getenv(RealPKCS11Env) == "1" {
		return nil
	}
	return fmt.Errorf("test guard: refusing to open the built-in wolfPKCS11-TPM module from a test binary: it uses "+
		"the machine's real TPM and token store; set %s=1 (the swtpm scripts do) to opt in", BuiltinModuleEnv)
}

// hardwareName reports whether p's file name names a module for hardware
// tokens.
func hardwareName(p string) bool {
	base := strings.ToLower(filepath.Base(p))
	for _, w := range hardwareModuleWords {
		if strings.Contains(base, w) {
			return true
		}
	}
	return false
}

func sameFile(a, b string) bool {
	if filepath.Clean(a) == filepath.Clean(b) {
		return true
	}
	sa, err1 := os.Stat(a)
	sb, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(sa, sb)
}

// underTemp reports whether the (already resolved) path p is in the temp
// directory (compared with the temp directory both as given and resolved:
// on macOS /var is a symlink to /private/var).
func underTemp(p string) bool {
	tmp := os.TempDir()
	for _, root := range []string{tmp, evalOr(tmp)} {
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
