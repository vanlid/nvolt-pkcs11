//go:build darwin || (linux && pkcs11)

package keyprovider

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// These tests load libfido2 when it is installed (Homebrew, apt) and
// resolve its symbols, but never list or open a device: the backend's
// device calls run realFIDO2Guard first, which panics in a test binary.

func TestLibfido2NotFound(t *testing.T) {
	_, err := openLibfido2([]string{filepath.Join(t.TempDir(), "libfido2.so.1")})
	var fe *fallbackError
	if err == nil || !errors.As(err, &fe) {
		t.Fatalf("missing libfido2: %v", err)
	}
	for _, want := range []string{"libfido2", "not found", libfido2InstallHint(runtime.GOOS)} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q", err, want)
		}
	}
	// Not a library at all.
	junk := filepath.Join(t.TempDir(), "libfido2.dylib")
	if err := os.WriteFile(junk, []byte("not a library"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := openLibfido2([]string{junk}); err == nil || !strings.Contains(err.Error(), "libfido2") {
		t.Fatalf("junk library: %v", err)
	}
}

// TestLibfido2WrongLibrary: a library without the libfido2 symbols (libcbor,
// installed with libfido2) is refused by name of the missing function.
func TestLibfido2WrongLibrary(t *testing.T) {
	var cbor string
	for _, p := range []string{"/opt/homebrew/lib/libcbor.dylib", "/usr/local/lib/libcbor.dylib",
		"/usr/lib/x86_64-linux-gnu/libcbor.so.0.10", "/usr/lib/aarch64-linux-gnu/libcbor.so.0.10"} {
		if _, err := os.Stat(p); err == nil {
			cbor = p
			break
		}
	}
	if cbor == "" {
		t.Skip("no libcbor to test with")
	}
	if _, err := openLibfido2([]string{cbor}); err == nil || !strings.Contains(err.Error(), "missing fido_init") {
		t.Fatalf("libcbor as libfido2: %v", err)
	}
}

// TestLibfido2LoadsAndResolves loads the installed libfido2 (skips without
// it), resolves every function, and checks the error-code constants against
// the library's own fido_strerr. No device is touched.
func TestLibfido2LoadsAndResolves(t *testing.T) {
	c, err := libfido2Candidates(runtime.GOOS, os.Getenv(libfido2EnvPath))
	if err != nil {
		t.Skipf("LIBFIDO2_PATH: %v", err)
	}
	l, err := openLibfido2(c)
	if err != nil {
		t.Skipf("libfido2 not installed here: %v", err)
	}
	t.Logf("loaded %s", l.path)
	for code, name := range map[int]string{
		fidoOK:                     "FIDO_ERR_SUCCESS",
		fidoErrInvalidParameter:    "FIDO_ERR_INVALID_PARAMETER",
		fidoErrTimeout:             "FIDO_ERR_TIMEOUT",
		fidoErrUnsupportedExt:      "FIDO_ERR_UNSUPPORTED_EXTENSION",
		fidoErrInvalidCredential:   "FIDO_ERR_INVALID_CREDENTIAL",
		fidoErrUnsupportedAlg:      "FIDO_ERR_UNSUPPORTED_ALGORITHM",
		fidoErrOperationDenied:     "FIDO_ERR_OPERATION_DENIED",
		fidoErrKeyStoreFull:        "FIDO_ERR_KEY_STORE_FULL",
		fidoErrUnsupportedOption:   "FIDO_ERR_UNSUPPORTED_OPTION",
		fidoErrKeepaliveCancel:     "FIDO_ERR_KEEPALIVE_CANCEL",
		fidoErrNoCredentials:       "FIDO_ERR_NO_CREDENTIALS",
		fidoErrUserActionTimeout:   "FIDO_ERR_USER_ACTION_TIMEOUT",
		fidoErrNotAllowed:          "FIDO_ERR_NOT_ALLOWED",
		fidoErrPINInvalid:          "FIDO_ERR_PIN_INVALID",
		fidoErrPINBlocked:          "FIDO_ERR_PIN_BLOCKED",
		fidoErrPINAuthInvalid:      "FIDO_ERR_PIN_AUTH_INVALID",
		fidoErrPINAuthBlocked:      "FIDO_ERR_PIN_AUTH_BLOCKED",
		fidoErrPINNotSet:           "FIDO_ERR_PIN_NOT_SET",
		fidoErrPINRequired:         "FIDO_ERR_PIN_REQUIRED",
		fidoErrPINPolicyViolation:  "FIDO_ERR_PIN_POLICY_VIOLATION",
		fidoErrActionTimeout:       "FIDO_ERR_ACTION_TIMEOUT",
		fidoErrUPRequired:          "FIDO_ERR_UP_REQUIRED",
		fidoErrUVBlocked:           "FIDO_ERR_UV_BLOCKED",
		fidoErrTX:                  "FIDO_ERR_TX",
		fidoErrRX:                  "FIDO_ERR_RX",
		fidoErrUserPresenceMissing: "FIDO_ERR_USER_PRESENCE_REQUIRED",
		fidoErrInternal:            "FIDO_ERR_INTERNAL",
	} {
		if got := l.strerr(int32(code)); got != name {
			t.Errorf("fido_strerr(%d) = %q, want %q (constant out of sync with libfido2)", code, got, name)
		}
	}
	// Object constructors/destructors and setters run without a device.
	cred := l.credNew()
	if cred == 0 {
		t.Fatal("fido_cred_new returned NULL")
	}
	if rc := l.credSetType(cred, fidoCOSEES256); rc != fidoOK {
		t.Errorf("fido_cred_set_type(COSE_ES256) = %d", rc)
	}
	if rc := l.credSetExt(cred, fidoExtHMACSecret); rc != fidoOK {
		t.Errorf("fido_cred_set_extensions(HMAC_SECRET) = %d", rc)
	}
	if rc := l.credSetRK(cred, fidoOptFalse); rc != fidoOK {
		t.Errorf("fido_cred_set_rk(FALSE) = %d", rc)
	}
	if rc := l.credSetRP(cred, cstr(fido2RPID), cstr("nvolt")); rc != fidoOK {
		t.Errorf("fido_cred_set_rp = %d", rc)
	}
	l.credFree(&cred)
	if cred != 0 {
		t.Error("fido_cred_free did not clear the pointer")
	}
	a := l.assertNew()
	if a == 0 {
		t.Fatal("fido_assert_new returned NULL")
	}
	salt := webauthnPRFSalt(make([]byte, 32))
	if rc := l.assertSetHMACSalt(a, cbytes(salt), uintptr(len(salt))); rc != fidoOK {
		t.Errorf("fido_assert_set_hmac_salt(32 bytes) = %d", rc)
	}
	if rc := l.assertSetHMACSalt(a, cbytes(salt[:16]), 16); rc == fidoOK {
		t.Error("fido_assert_set_hmac_salt accepted a 16-byte salt")
	}
	if rc := l.assertSetExt(a, fidoExtHMACSecret); rc != fidoOK {
		t.Errorf("fido_assert_set_extensions(HMAC_SECRET) = %d", rc)
	}
	l.assertFree(&a)
	if a != 0 {
		t.Error("fido_assert_free did not clear the pointer")
	}

	// The device calls are guarded: listing devices from a test panics
	// before libfido2 enumerates anything.
	t.Setenv("NVOLT_TEST_REAL_FIDO2", "")
	for name, f := range map[string]func(){
		"Devices": func() { _, _ = libfido2Backend{l: l}.Devices() },
		"Open":    func() { _, _ = libfido2Backend{l: l}.Open("/dev/null") },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("libfido2Backend.%s did not hit realFIDO2Guard in a test", name)
				}
			}()
			f()
		}()
	}
}
