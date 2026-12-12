package keyprovider

// The fido2 sealer on macOS and Linux (rc2 item 29): the hmacSecretDevice
// seam bound to Yubico's libfido2 (the CTAP2 library OpenSSH uses for -sk
// keys), loaded at runtime with purego in seal_fido2_libfido2.go. This file
// is the device logic, written against the small ctapBackend interface so
// it builds and is tested on every OS with a fake authenticator; the binary
// stays cgo-free.
//
// Byte compatibility with the Windows path (seal_fido2_windows.go) is the
// point: a seed sealed on Windows opens on a Mac and the reverse. Both send
// the same request to the same credential:
//
//   - RP ID nvolt.local, a NON-resident ES256 credential with the
//     hmac-secret extension, user handle SHA-256("nvolt/fido2/user|" +
//     machine ID); the credential ID lives only in the sealed payload.
//   - PRF mode: webauthn.dll turns the PRF input salt into the hmac-secret
//     salt SHA-256("WebAuthn PRF" || 0x00 || salt) (webauthn.h; notes in
//     docs/superpowers/notes/2026-12-C-webauthn-notes.md). libfido2 sends
//     the hmac-secret salt raw, so this file applies the same transform.
//   - User verification: Windows requires UV (the YubiKey's FIDO2 PIN).
//     libfido2 gets UV from the PIN too (pinUvAuthToken), so the key uses
//     the same with-UV CredRandom (CTAP 2.1 keeps one per UV state). A key
//     with no FIDO2 PIN is refused: without UV the output would differ.
//
// The AES key derivation and payload layout are fido2Sealer's
// (seal_fido2.go), shared by both paths unchanged.

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"

	"github.com/iluxav/nvolt/internal/vault"
)

// webauthnPRFLabel is the WebAuthn PRF extension's salt prefix (WebAuthn L3
// §10.1.4; webauthn.h). Shared with every WebAuthn client: never change it.
const webauthnPRFLabel = "WebAuthn PRF"

// webauthnPRFSalt is the hmac-secret salt a WebAuthn client (webauthn.dll in
// PRF mode, browsers) sends for the PRF input salt:
// SHA-256("WebAuthn PRF" || 0x00 || salt).
func webauthnPRFSalt(salt []byte) []byte {
	h := sha256.New()
	h.Write([]byte(webauthnPRFLabel))
	h.Write([]byte{0})
	h.Write(salt)
	return h.Sum(nil)
}

// fido2UserHandle is the WebAuthn user handle of the credential for user
// (the machine ID), as on Windows (seal_fido2_windows.go): 32 bytes, within
// WebAuthn's 64-byte limit.
func fido2UserHandle(user string) []byte {
	h := sha256.Sum256([]byte("nvolt/fido2/user|" + user))
	return h[:]
}

// libfido2 constants (fido/param.h, fido/types.h, fido/err.h, fido.h).
const (
	fidoOK                 = 0
	fidoExtHMACSecret      = 0x01 // FIDO_EXT_HMAC_SECRET
	fidoOptOmit            = 0    // FIDO_OPT_OMIT
	fidoOptFalse           = 1    // FIDO_OPT_FALSE
	fidoCOSEES256          = -7   // COSE_ES256
	fidoDisableU2FFallback = 0x02 // fido_init flag FIDO_DISABLE_U2F_FALLBACK
	fidoMaxDevices         = 16

	fidoErrInvalidParameter    = 0x02
	fidoErrTimeout             = 0x05
	fidoErrUnsupportedExt      = 0x16
	fidoErrInvalidCredential   = 0x22
	fidoErrUnsupportedAlg      = 0x26
	fidoErrOperationDenied     = 0x27
	fidoErrKeyStoreFull        = 0x28
	fidoErrUnsupportedOption   = 0x2b
	fidoErrKeepaliveCancel     = 0x2d
	fidoErrNoCredentials       = 0x2e
	fidoErrUserActionTimeout   = 0x2f
	fidoErrNotAllowed          = 0x30
	fidoErrPINInvalid          = 0x31
	fidoErrPINBlocked          = 0x32
	fidoErrPINAuthInvalid      = 0x33
	fidoErrPINAuthBlocked      = 0x34
	fidoErrPINNotSet           = 0x35
	fidoErrPINRequired         = 0x36
	fidoErrPINPolicyViolation  = 0x37
	fidoErrActionTimeout       = 0x3a
	fidoErrUPRequired          = 0x3b
	fidoErrUVBlocked           = 0x3c
	fidoErrTX                  = -1
	fidoErrRX                  = -2
	fidoErrInternal            = -9
	fidoErrUserPresenceMissing = -8
)

// fidoError is a non-FIDO_OK libfido2 return code.
type fidoError struct {
	op   string // libfido2 function
	code int
	str  string // fido_strerr(code), may be ""
}

func (e *fidoError) Error() string {
	if e.str != "" {
		return fmt.Sprintf("%s: %s (libfido2 %d)", e.op, e.str, e.code)
	}
	return fmt.Sprintf("%s: libfido2 error %d", e.op, e.code)
}

// ctapBackend is what the sealer needs from libfido2: list the FIDO
// authenticators and open one. The real one (seal_fido2_libfido2.go) runs
// realFIDO2Guard before touching any device; tests use a fake.
type ctapBackend interface {
	// Devices returns the paths of the connected FIDO authenticators.
	Devices() ([]string, error)
	// Open opens one of them.
	Open(path string) (ctapDevice, error)
}

// ctapDevice is one opened authenticator.
type ctapDevice interface {
	IsFIDO2() bool
	HasPIN() bool
	// MakeCredential creates a non-resident ES256 credential with the
	// hmac-secret extension and returns its ID. pin authorises it (UV).
	MakeCredential(rpID, rpName string, userID []byte, userName string, clientDataHash, pin []byte) ([]byte, error)
	// GetAssertion asserts credID (allow list of one) with the hmac-secret
	// extension and returns the hmac-secret output for hmacSalt (sent as is).
	GetAssertion(rpID string, credID, clientDataHash, hmacSalt, pin []byte) ([]byte, error)
	Close()
}

// libfido2Device is the hmacSecretDevice backed by libfido2 (macOS, Linux).
type libfido2Device struct {
	backend ctapBackend
	// readPIN asks for the security key's FIDO2 PIN (terminal, no echo).
	readPIN func() ([]byte, error)
	// notify tells the user to touch the key (stderr).
	notify func(msg string)
	pin    []byte // the PIN, kept within one Seal/Unseal (Seal: create + derive); wiped when it returns
	// procPIN, when set, keeps the PIN for the rest of the process (rc2
	// finding 7 d): one pqvolt command (e.g. `machine upgrade --rotate-pq`:
	// unseal the old seed, seal the new one, round-trip check) asks for it
	// once instead of once per Seal/Unseal. The real device uses
	// processFIDO2PIN; nil (tests) keeps the per-operation behaviour.
	procPIN *fido2PINCache
	// shared, when set, may supply the PIV/PKCS#11 PIN this process just
	// verified as the FIDO2 PIN, once (rc2 UX3-a, key_source.fido2_pin
	// same-as-pkcs11). The real device uses processSharedPIN; nil (most
	// tests) asks as before.
	shared *sharedPINPolicy
}

// fido2PINCache holds a FIDO2 PIN in memory for one pqvolt process: never
// written anywhere, wiped on a wrong/blocked PIN and by ForgetFIDO2PIN, which
// the CLI calls when the command ends (so it is never kept across commands).
type fido2PINCache struct {
	mu  sync.Mutex
	pin []byte
}

// get returns a copy of the kept PIN (nil when none).
func (c *fido2PINCache) get() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pin == nil {
		return nil
	}
	return append([]byte(nil), c.pin...)
}

// set keeps a copy of pin.
func (c *fido2PINCache) set(pin []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.pin)
	c.pin = append([]byte(nil), pin...)
}

// forget wipes the kept PIN.
func (c *fido2PINCache) forget() {
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.pin)
	c.pin = nil
}

// processFIDO2PIN is the FIDO2 PIN of this process (libfido2 path; Windows
// asks in its own Security dialog, which pqvolt does not see).
var processFIDO2PIN fido2PINCache

// processPKCS11PIN is the PKCS#11 (YubiKey PIV) PIN this process logged in
// with, kept only so the fido2 sealer can offer it to the FIDO2 key once when
// key_source.fido2_pin is same-as-pkcs11 (rc2 UX3-a). Set by loginSession
// after C_Login accepted a non-empty PIN; memory only, wiped by
// ForgetFIDO2PIN.
var processPKCS11PIN fido2PINCache

// ForgetFIDO2PIN wipes the PINs kept for this process (the FIDO2 PIN and the
// PKCS#11 PIN kept for the shared-PIN setting) and the process's shared-PIN
// state. The CLI calls it when a command ends, success or not.
func ForgetFIDO2PIN() {
	processFIDO2PIN.forget()
	processPKCS11PIN.forget()
	processSharedPIN.reset()
	vault.ForgetFIDO2PINDecision()
}

// fido2PINAttempts bounds the PIN prompts in one call: a YubiKey blocks
// the PIN until it is re-inserted after 3 wrong PINs in a row.
const fido2PINAttempts = 3

// open finds the one connected FIDO2 key and checks it can do what Windows
// does (FIDO2, PIN set).
func (d *libfido2Device) open() (ctapDevice, error) {
	paths, err := d.backend.Devices()
	if err != nil {
		return nil, err
	}
	switch len(paths) {
	case 0:
		return nil, errors.New("no FIDO2 security key found; insert the YubiKey and retry" + fido2UdevHint())
	case 1:
	default:
		return nil, fmt.Errorf("%d FIDO security keys are connected; leave only the one that seals this machine's seed inserted and retry", len(paths))
	}
	dev, err := d.backend.Open(paths[0])
	if err != nil {
		return nil, fmt.Errorf("open security key %s: %w%s", paths[0], err, fido2UdevHint())
	}
	if !dev.IsFIDO2() {
		dev.Close()
		return nil, errors.New("the security key does not support FIDO2 (CTAP2); the fido2 sealer needs FIDO2 hmac-secret")
	}
	if !dev.HasPIN() {
		dev.Close()
		return nil, errors.New("the security key has no FIDO2 PIN; set one first (`ykman fido access change-pin`): " +
			"the fido2 sealer always uses user verification (as Windows does), so the sealed seed opens on every OS")
	}
	return dev, nil
}

// forgetSecrets wipes the PIN (fido2Sealer calls it when a Seal or Unseal
// returns, success or not).
func (d *libfido2Device) forgetSecrets() {
	clear(d.pin)
	d.pin = nil
}

// probeOneKeyWithPIN is --sealer auto's check on macOS/Linux: exactly one
// FIDO2 key with a FIDO2 PIN is connected. It opens the key only for the
// CTAPHID init and getInfo libfido2 does on open (no touch, no PIN).
func probeOneKeyWithPIN(b ctapBackend) error {
	paths, err := b.Devices()
	if err != nil {
		return &fallbackError{reason: "cannot list FIDO2 security keys: " + err.Error()}
	}
	switch len(paths) {
	case 0:
		return &fallbackError{reason: "no FIDO2 security key is connected (insert the YubiKey, or pass --sealer fido2)" + fido2UdevHint()}
	case 1:
	default:
		return &fallbackError{reason: fmt.Sprintf("%d FIDO security keys are connected (leave one inserted, or pass --sealer fido2)", len(paths))}
	}
	dev, err := b.Open(paths[0])
	if err != nil {
		return &fallbackError{reason: fmt.Sprintf("cannot open the security key (%v)%s", err, fido2UdevHint())}
	}
	defer dev.Close()
	if !dev.IsFIDO2() {
		return &fallbackError{reason: "the security key does not support FIDO2"}
	}
	if !dev.HasPIN() {
		return &fallbackError{reason: "the security key has no FIDO2 PIN (set one: `ykman fido access change-pin`)"}
	}
	return nil
}

// withPIN runs op with the FIDO2 PIN, asking for it (again) when it is not
// known or was wrong.
func (d *libfido2Device) withPIN(op func(pin []byte) ([]byte, error)) ([]byte, error) {
	for try := 0; ; try++ {
		if d.pin == nil && d.procPIN != nil {
			d.pin = d.procPIN.get()
		}
		usingShared := false
		if d.pin == nil && try == 0 && d.shared != nil {
			// One try with the PIV PIN. It counts as one of the
			// fido2PINAttempts, so the key never sees more wrong PINs in
			// a row than without the setting.
			if p := d.shared.candidate(d.notify); len(p) > 0 {
				d.pin, usingShared = p, true
			}
		}
		if d.pin == nil {
			p, err := d.readPIN()
			if err != nil {
				return nil, err
			}
			if len(p) == 0 {
				return nil, errors.New("no FIDO2 PIN entered")
			}
			d.pin = p
		}
		out, err := op(d.pin)
		var fe *fidoError
		badPIN := err != nil && errors.As(err, &fe) &&
			(fe.code == fidoErrPINInvalid || fe.code == fidoErrPINBlocked || fe.code == fidoErrPINAuthBlocked)
		if badPIN && d.procPIN != nil {
			d.procPIN.forget()
		}
		if badPIN && usingShared {
			d.shared.rejected(d.notify)
		}
		if badPIN && fe.code == fidoErrPINInvalid && try+1 < fido2PINAttempts {
			clear(d.pin)
			d.pin = nil
			if !usingShared { // rejected already said why it asks
				d.notify("Wrong FIDO2 PIN; try again.")
			}
			continue
		}
		if badPIN {
			clear(d.pin)
			d.pin = nil
		}
		if err == nil && d.procPIN != nil {
			d.procPIN.set(d.pin) // a PIN the key accepted
		}
		return out, err
	}
}

func newClientDataHash() ([]byte, error) {
	// Nothing verifies the signature (the sealer only wants the
	// hmac-secret output); a random hash, like Windows' random challenge.
	b := make([]byte, 32)
	_, err := rand.Read(b)
	return b, err
}

// Create makes the credential (touch + PIN), as webauthnDevice.Create.
func (d *libfido2Device) Create(rpID, user string) ([]byte, error) {
	dev, err := d.open()
	if err != nil {
		return nil, err
	}
	defer dev.Close()
	cdh, err := newClientDataHash()
	if err != nil {
		return nil, err
	}
	id, err := d.withPIN(func(pin []byte) ([]byte, error) {
		d.notify("Touch the security key to create the FIDO2 credential that seals the ML-KEM seed...")
		return dev.MakeCredential(rpID, "nvolt", fido2UserHandle(user), user, cdh, pin)
	})
	if err != nil {
		return nil, fido2CTAPError("create credential", err)
	}
	return id, nil
}

// Derive returns the PRF output for salt (touch, PIN as needed), as
// webauthnDevice.Derive: the hmac-secret salt is the PRF transform of salt.
func (d *libfido2Device) Derive(credID, salt []byte) ([]byte, error) {
	if len(credID) == 0 || len(salt) == 0 {
		return nil, errors.New("fido2 sealer: empty credential ID or salt")
	}
	dev, err := d.open()
	if err != nil {
		return nil, err
	}
	defer dev.Close()
	cdh, err := newClientDataHash()
	if err != nil {
		return nil, err
	}
	hs := webauthnPRFSalt(salt)
	out, err := d.withPIN(func(pin []byte) ([]byte, error) {
		d.notify("Touch the security key to unlock the ML-KEM seed...")
		return dev.GetAssertion(fido2RPID, credID, cdh, hs, pin)
	})
	if err != nil {
		return nil, fido2CTAPError("get assertion", err)
	}
	if len(out) == 0 {
		return nil, errors.New("security key returned no hmac-secret output; it may not support the FIDO2 hmac-secret extension")
	}
	return out, nil
}

// fido2CTAPError maps libfido2 errors to the messages the Windows path
// gives (webauthnHRError). A missing credential wraps
// errFIDO2CredentialMissing.
func fido2CTAPError(op string, err error) error {
	var fe *fidoError
	if !errors.As(err, &fe) {
		return fmt.Errorf("%s: %w", op, err)
	}
	switch fe.code {
	case fidoErrNoCredentials, fidoErrInvalidCredential:
		return fmt.Errorf("%s: %w (%v)", op, errFIDO2CredentialMissing, err)
	case fidoErrPINInvalid:
		return fmt.Errorf("%s: wrong FIDO2 PIN (%v)", op, err)
	case fidoErrPINBlocked:
		return fmt.Errorf("%s: the FIDO2 PIN is blocked (too many wrong PINs); only a FIDO reset of the key "+
			"unblocks it, which deletes its credentials (%v)", op, err)
	case fidoErrPINAuthBlocked:
		return fmt.Errorf("%s: too many wrong PINs in a row; remove and re-insert the security key, then retry (%v)", op, err)
	case fidoErrPINNotSet, fidoErrPINRequired, fidoErrPINPolicyViolation:
		return fmt.Errorf("%s: the security key needs a FIDO2 PIN (`ykman fido access change-pin`) (%v)", op, err)
	case fidoErrActionTimeout, fidoErrUserActionTimeout, fidoErrTimeout, fidoErrKeepaliveCancel,
		fidoErrOperationDenied, fidoErrNotAllowed, fidoErrUPRequired, fidoErrUserPresenceMissing:
		return fmt.Errorf("%s: not confirmed on the security key (cancelled or timed out; touch the key "+
			"when it blinks) (%v)", op, err)
	case fidoErrUnsupportedExt, fidoErrUnsupportedOption, fidoErrUnsupportedAlg, fidoErrInvalidParameter:
		return fmt.Errorf("%s: the security key does not support this request (non-resident ES256 "+
			"credential with hmac-secret and PIN) (%v)", op, err)
	case fidoErrKeyStoreFull:
		return fmt.Errorf("%s: the security key has no room for another credential (%v)", op, err)
	case fidoErrUVBlocked:
		return fmt.Errorf("%s: user verification is blocked on the security key (%v)", op, err)
	case fidoErrTX, fidoErrRX:
		return fmt.Errorf("%s: lost contact with the security key (removed?) (%v)", op, err)
	}
	return fmt.Errorf("%s: %w", op, err)
}

// fido2UdevHint is the Linux hint about device permissions.
func fido2UdevHint() string {
	if runtime.GOOS != "linux" {
		return ""
	}
	return " (on Linux a non-root user needs the udev rules libfido2 ships, 70-u2f.rules: " +
		"`apt install libfido2-1` installs them (or `apt install libu2f-udev`); re-plug the key afterwards)"
}

// libfido2EnvPath overrides the libfido2 search (a file, or a directory
// holding it).
const libfido2EnvPath = "LIBFIDO2_PATH"

// libfido2Candidates is the libfido2 search order for goos: LIBFIDO2_PATH
// alone when set (it must be absolute: a relative or bare name would make
// the dynamic loader search the current directory); else absolute paths in
// the usual library directories. Only on Linux the bare soname comes last
// (glibc's loader search: ld.so.cache, LD_LIBRARY_PATH; never the current
// directory). macOS gets no bare name: dyld would also try the current
// directory, so a repository could plant a libfido2.1.dylib (review item 29).
func libfido2Candidates(goos, env string) ([]string, error) {
	var names, dirs []string
	switch goos {
	case "windows":
		// Only the opt-in direct path (C4) loads libfido2 on Windows, from
		// LIBFIDO2_PATH alone: no default folder, and never a bare name
		// (LoadLibrary would search the current directory and PATH, in an
		// elevated process).
		names = []string{"fido2.dll"}
		if env == "" {
			return nil, fmt.Errorf("%s is not set (on Windows %s=1 needs it: the absolute path of fido2.dll, "+
				"or of its folder; there is no default search)", libfido2EnvPath, fido2DirectEnv)
		}
	case "darwin":
		names = []string{"libfido2.1.dylib", "libfido2.dylib"}
		dirs = []string{"/opt/homebrew/lib", "/usr/local/lib", "/opt/local/lib"}
	default:
		names = []string{"libfido2.so.1", "libfido2.so"}
		dirs = []string{
			"/usr/lib/x86_64-linux-gnu", "/usr/lib/aarch64-linux-gnu", "/usr/lib64", "/usr/lib",
			"/lib/x86_64-linux-gnu", "/lib/aarch64-linux-gnu", "/lib64", "/lib", "/usr/local/lib",
			"/home/linuxbrew/.linuxbrew/lib",
		}
	}
	if env != "" {
		if !filepath.IsAbs(env) {
			return nil, fmt.Errorf("%s must be an absolute path (got %q): a relative or bare name would be searched "+
				"for in the current directory", libfido2EnvPath, env)
		}
		if st, err := os.Stat(env); err == nil && st.IsDir() {
			out := make([]string, 0, len(names))
			for _, n := range names {
				out = append(out, filepath.Join(env, n))
			}
			return out, nil
		}
		return []string{env}, nil
	}
	var out []string
	for _, d := range dirs {
		for _, n := range names {
			out = append(out, filepath.Join(d, n))
		}
	}
	if goos == "linux" {
		out = append(out, names[0])
	}
	return out, nil
}

// libfido2InstallHint says how to get libfido2 on goos.
func libfido2InstallHint(goos string) string {
	switch goos {
	case "darwin":
		return "install it with `brew install libfido2`, or set LIBFIDO2_PATH to libfido2.dylib"
	case "windows":
		return "download the Windows build from Yubico (developers.yubico.com/libfido2) and set LIBFIDO2_PATH " +
			"to the absolute path of fido2.dll (or its folder), or unset NVOLT_FIDO2_DIRECT to use Windows WebAuthn"
	case "linux":
		return "install it with `apt install libfido2-1` (Debian/Ubuntu; also installs the udev rules " +
			"70-u2f.rules a non-root user needs for the key) or `dnf install libfido2` (Fedora), " +
			"or set LIBFIDO2_PATH to libfido2.so.1"
	}
	return "set LIBFIDO2_PATH to the libfido2 shared library"
}

// libfido2Required are the libfido2 functions the binding resolves (all
// present since libfido2 1.5).
var libfido2Required = []string{
	"fido_init", "fido_strerr",
	"fido_dev_info_new", "fido_dev_info_manifest", "fido_dev_info_ptr", "fido_dev_info_path", "fido_dev_info_free",
	"fido_dev_new", "fido_dev_open", "fido_dev_close", "fido_dev_free", "fido_dev_is_fido2", "fido_dev_has_pin",
	"fido_cred_new", "fido_cred_free", "fido_cred_set_type", "fido_cred_set_clientdata_hash", "fido_cred_set_rp",
	"fido_cred_set_user", "fido_cred_set_extensions", "fido_cred_set_rk", "fido_cred_set_uv",
	"fido_dev_make_cred", "fido_cred_id_ptr", "fido_cred_id_len",
	"fido_assert_new", "fido_assert_free", "fido_assert_set_clientdata_hash", "fido_assert_set_rp",
	"fido_assert_allow_cred", "fido_assert_set_extensions", "fido_assert_set_hmac_salt", "fido_assert_set_uv",
	"fido_dev_get_assert", "fido_assert_count", "fido_assert_hmac_secret_ptr", "fido_assert_hmac_secret_len",
}

// libfido2Missing is the sealer error when libfido2 cannot be loaded.
func libfido2Missing(detail string) error {
	return &fallbackError{reason: fmt.Sprintf("the fido2 sealer needs libfido2 (Yubico's FIDO2 library) on this %s, "+
		"and it was not found or could not be loaded (%s); %s", fido2OSName(runtime.GOOS), detail,
		libfido2InstallHint(runtime.GOOS))}
}

func fido2OSName(goos string) string {
	switch goos {
	case "darwin":
		return "Mac"
	case "linux":
		return "Linux machine"
	case "windows":
		return "Windows machine (NVOLT_FIDO2_DIRECT=1)"
	}
	return goos + " machine"
}
