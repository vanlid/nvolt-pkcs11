//go:build darwin || (linux && pkcs11)

package keyprovider

// libfido2 binding for the fido2 sealer on macOS and Linux (rc2 item 29),
// loaded at runtime with purego like the PKCS#11 modules: no cgo, and a
// machine without libfido2 only loses the fido2 sealer. Linux needs the
// pkcs11 build (the release pqvolt-linux-<arch> binaries): purego makes a
// binary dynamically linked, and the no-pkcs11 static Linux build must stay
// static. The device logic is in seal_fido2_ctap.go; this file only calls
// libfido2.

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
	"golang.org/x/term"

	"github.com/iluxav/nvolt/internal/pinentry"
	"github.com/iluxav/nvolt/internal/testguard"
	"github.com/iluxav/nvolt/pkg/core/seal"
)

// libfido2 holds the resolved functions. Opaque C pointers are uintptr;
// const char * arguments are NUL-terminated []byte (cstr).
type libfido2 struct {
	path string

	init   func(flags int32)
	strerr func(code int32) string

	devInfoNew      func(n uintptr) uintptr
	devInfoManifest func(list uintptr, n uintptr, olen *uintptr) int32
	devInfoPtr      func(list uintptr, i uintptr) uintptr
	devInfoPath     func(di uintptr) string
	devInfoFree     func(list *uintptr, n uintptr)

	devNew     func() uintptr
	devOpen    func(dev uintptr, path *byte) int32
	devClose   func(dev uintptr) int32
	devFree    func(dev *uintptr)
	devIsFIDO2 func(dev uintptr) bool
	devHasPIN  func(dev uintptr) bool

	credNew           func() uintptr
	credFree          func(cred *uintptr)
	credSetType       func(cred uintptr, cose int32) int32
	credSetClientData func(cred uintptr, p *byte, n uintptr) int32
	credSetRP         func(cred uintptr, id, name *byte) int32
	credSetUser       func(cred uintptr, id *byte, n uintptr, name, display, icon *byte) int32
	credSetExt        func(cred uintptr, ext int32) int32
	credSetRK         func(cred uintptr, opt int32) int32
	credSetUV         func(cred uintptr, opt int32) int32
	makeCred          func(dev, cred uintptr, pin *byte) int32
	credIDPtr         func(cred uintptr) *byte
	credIDLen         func(cred uintptr) uintptr

	assertNew           func() uintptr
	assertFree          func(a *uintptr)
	assertSetClientData func(a uintptr, p *byte, n uintptr) int32
	assertSetRP         func(a uintptr, id *byte) int32
	assertAllowCred     func(a uintptr, p *byte, n uintptr) int32
	assertSetExt        func(a uintptr, ext int32) int32
	assertSetHMACSalt   func(a uintptr, p *byte, n uintptr) int32
	assertSetUV         func(a uintptr, opt int32) int32
	getAssert           func(dev, a uintptr, pin *byte) int32
	assertCount         func(a uintptr) uintptr
	hmacSecretPtr       func(a uintptr, i uintptr) *byte
	hmacSecretLen       func(a uintptr, i uintptr) uintptr
}

var (
	libfido2Once sync.Once
	libfido2Lib  *libfido2
	libfido2Err  error
)

// loadLibfido2 finds, loads and resolves libfido2 once per process. It
// opens no device (only fido_init runs).
func loadLibfido2() (*libfido2, error) {
	libfido2Once.Do(func() {
		c, err := libfido2Candidates(runtime.GOOS, os.Getenv(libfido2EnvPath))
		if err != nil {
			libfido2Err = libfido2Missing(err.Error())
			return
		}
		libfido2Lib, libfido2Err = openLibfido2(c)
	})
	return libfido2Lib, libfido2Err
}

func openLibfido2(candidates []string) (*libfido2, error) {
	var tried []string
	for _, c := range candidates {
		if strings.Contains(c, "/") {
			if _, err := os.Stat(c); err != nil {
				tried = append(tried, c+": not found")
				continue
			}
		}
		h, err := purego.Dlopen(c, purego.RTLD_NOW|purego.RTLD_LOCAL)
		if err != nil {
			tried = append(tried, fmt.Sprintf("%s: %v", c, err))
			continue
		}
		l, err := bindLibfido2(h)
		if err != nil {
			_ = purego.Dlclose(h)
			return nil, libfido2Missing(fmt.Sprintf("%s: %v", c, err))
		}
		l.path = c
		l.init(fidoDisableU2FFallback)
		return l, nil
	}
	detail := "searched " + strings.Join(candidates, ", ")
	if len(candidates) == 1 {
		detail = strings.Join(tried, "; ")
	}
	return nil, libfido2Missing(detail)
}

// bindLibfido2 resolves every function; a missing one means a libfido2 too
// old for the sealer (or not libfido2).
func bindLibfido2(h uintptr) (*libfido2, error) {
	for _, name := range libfido2Required {
		if _, err := purego.Dlsym(h, name); err != nil {
			return nil, fmt.Errorf("missing %s (libfido2 1.5 or later is needed)", name)
		}
	}
	l := &libfido2{}
	reg := func(fn any, name string) { purego.RegisterLibFunc(fn, h, name) }
	reg(&l.init, "fido_init")
	reg(&l.strerr, "fido_strerr")
	reg(&l.devInfoNew, "fido_dev_info_new")
	reg(&l.devInfoManifest, "fido_dev_info_manifest")
	reg(&l.devInfoPtr, "fido_dev_info_ptr")
	reg(&l.devInfoPath, "fido_dev_info_path")
	reg(&l.devInfoFree, "fido_dev_info_free")
	reg(&l.devNew, "fido_dev_new")
	reg(&l.devOpen, "fido_dev_open")
	reg(&l.devClose, "fido_dev_close")
	reg(&l.devFree, "fido_dev_free")
	reg(&l.devIsFIDO2, "fido_dev_is_fido2")
	reg(&l.devHasPIN, "fido_dev_has_pin")
	reg(&l.credNew, "fido_cred_new")
	reg(&l.credFree, "fido_cred_free")
	reg(&l.credSetType, "fido_cred_set_type")
	reg(&l.credSetClientData, "fido_cred_set_clientdata_hash")
	reg(&l.credSetRP, "fido_cred_set_rp")
	reg(&l.credSetUser, "fido_cred_set_user")
	reg(&l.credSetExt, "fido_cred_set_extensions")
	reg(&l.credSetRK, "fido_cred_set_rk")
	reg(&l.credSetUV, "fido_cred_set_uv")
	reg(&l.makeCred, "fido_dev_make_cred")
	reg(&l.credIDPtr, "fido_cred_id_ptr")
	reg(&l.credIDLen, "fido_cred_id_len")
	reg(&l.assertNew, "fido_assert_new")
	reg(&l.assertFree, "fido_assert_free")
	reg(&l.assertSetClientData, "fido_assert_set_clientdata_hash")
	reg(&l.assertSetRP, "fido_assert_set_rp")
	reg(&l.assertAllowCred, "fido_assert_allow_cred")
	reg(&l.assertSetExt, "fido_assert_set_extensions")
	reg(&l.assertSetHMACSalt, "fido_assert_set_hmac_salt")
	reg(&l.assertSetUV, "fido_assert_set_uv")
	reg(&l.getAssert, "fido_dev_get_assert")
	reg(&l.assertCount, "fido_assert_count")
	reg(&l.hmacSecretPtr, "fido_assert_hmac_secret_ptr")
	reg(&l.hmacSecretLen, "fido_assert_hmac_secret_len")
	return l, nil
}

// cstr is s as a NUL-terminated C string (kept alive by the caller's use).
func cstr(s string) *byte {
	b := make([]byte, len(s)+1)
	copy(b, s)
	return &b[0]
}

// cbytes is a pointer to a copy of b (nil for empty b).
func cbytes(b []byte) *byte {
	if len(b) == 0 {
		return nil
	}
	c := append([]byte(nil), b...)
	return &c[0]
}

// pinCStr is the PIN as a C string, and a function that wipes it.
func pinCStr(pin []byte) (*byte, func()) {
	if len(pin) == 0 {
		return nil, func() {}
	}
	b := make([]byte, len(pin)+1)
	copy(b, pin)
	return &b[0], func() { clear(b) }
}

func (l *libfido2) err(op string, rc int32) error {
	if rc == fidoOK {
		return nil
	}
	return &fidoError{op: op, code: int(rc), str: l.strerr(rc)}
}

// libfido2Backend is the real ctapBackend. realFIDO2Guard runs before any
// device is listed or opened, so a test binary never reaches the user's key.
type libfido2Backend struct{ l *libfido2 }

func (b libfido2Backend) Devices() ([]string, error) {
	realFIDO2Guard("libfido2 device list")
	l := b.l
	list := l.devInfoNew(fidoMaxDevices)
	if list == 0 {
		return nil, errors.New("fido_dev_info_new failed")
	}
	defer l.devInfoFree(&list, fidoMaxDevices)
	var n uintptr
	if err := l.err("fido_dev_info_manifest", l.devInfoManifest(list, fidoMaxDevices, &n)); err != nil {
		return nil, err
	}
	paths := make([]string, 0, n)
	for i := uintptr(0); i < n; i++ {
		if di := l.devInfoPtr(list, i); di != 0 {
			if p := l.devInfoPath(di); p != "" {
				paths = append(paths, p)
			}
		}
	}
	return paths, nil
}

func (b libfido2Backend) Open(path string) (ctapDevice, error) {
	realFIDO2Guard("libfido2 device open")
	l := b.l
	dev := l.devNew()
	if dev == 0 {
		return nil, errors.New("fido_dev_new failed")
	}
	if err := l.err("fido_dev_open", l.devOpen(dev, cstr(path))); err != nil {
		l.devFree(&dev)
		return nil, err
	}
	return &libfido2Dev{l: l, dev: dev}, nil
}

type libfido2Dev struct {
	l   *libfido2
	dev uintptr
}

func (d *libfido2Dev) IsFIDO2() bool { return d.l.devIsFIDO2(d.dev) }
func (d *libfido2Dev) HasPIN() bool  { return d.l.devHasPIN(d.dev) }

func (d *libfido2Dev) Close() {
	if d.dev != 0 {
		d.l.devClose(d.dev)
		d.l.devFree(&d.dev)
	}
}

func (d *libfido2Dev) MakeCredential(rpID, rpName string, userID []byte, userName string, cdh, pin []byte) ([]byte, error) {
	realFIDO2Guard("libfido2 MakeCredential")
	l := d.l
	cred := l.credNew()
	if cred == 0 {
		return nil, errors.New("fido_cred_new failed")
	}
	defer l.credFree(&cred)
	name := cstr(userName)
	steps := []struct {
		op string
		rc int32
	}{
		{"fido_cred_set_type", l.credSetType(cred, fidoCOSEES256)},
		{"fido_cred_set_clientdata_hash", l.credSetClientData(cred, cbytes(cdh), uintptr(len(cdh)))},
		{"fido_cred_set_rp", l.credSetRP(cred, cstr(rpID), cstr(rpName))},
		{"fido_cred_set_user", l.credSetUser(cred, cbytes(userID), uintptr(len(userID)), name, name, nil)},
		{"fido_cred_set_extensions", l.credSetExt(cred, fidoExtHMACSecret)},
		// Non-resident, as on Windows (bRequireResidentKey = FALSE): no
		// discoverable-credential slot on the key.
		{"fido_cred_set_rk", l.credSetRK(cred, fidoOptFalse)},
		// UV comes from the PIN (pinUvAuthParam); the "uv" option is left
		// out: a YubiKey without built-in UV rejects it.
		{"fido_cred_set_uv", l.credSetUV(cred, fidoOptOmit)},
	}
	for _, s := range steps {
		if err := l.err(s.op, s.rc); err != nil {
			return nil, err
		}
	}
	p, wipe := pinCStr(pin)
	rc := l.makeCred(d.dev, cred, p)
	wipe()
	if err := l.err("fido_dev_make_cred", rc); err != nil {
		return nil, err
	}
	n := l.credIDLen(cred)
	ptr := l.credIDPtr(cred)
	if n == 0 || ptr == nil {
		return nil, errors.New("fido_dev_make_cred returned no credential ID")
	}
	return append([]byte(nil), unsafe.Slice(ptr, n)...), nil
}

func (d *libfido2Dev) GetAssertion(rpID string, credID, cdh, hmacSalt, pin []byte) ([]byte, error) {
	realFIDO2Guard("libfido2 GetAssertion")
	l := d.l
	a := l.assertNew()
	if a == 0 {
		return nil, errors.New("fido_assert_new failed")
	}
	defer l.assertFree(&a)
	steps := []struct {
		op string
		rc int32
	}{
		{"fido_assert_set_clientdata_hash", l.assertSetClientData(a, cbytes(cdh), uintptr(len(cdh)))},
		{"fido_assert_set_rp", l.assertSetRP(a, cstr(rpID))},
		{"fido_assert_allow_cred", l.assertAllowCred(a, cbytes(credID), uintptr(len(credID)))},
		{"fido_assert_set_extensions", l.assertSetExt(a, fidoExtHMACSecret)},
		{"fido_assert_set_hmac_salt", l.assertSetHMACSalt(a, cbytes(hmacSalt), uintptr(len(hmacSalt)))},
		{"fido_assert_set_uv", l.assertSetUV(a, fidoOptOmit)},
	}
	for _, s := range steps {
		if err := l.err(s.op, s.rc); err != nil {
			return nil, err
		}
	}
	p, wipe := pinCStr(pin)
	rc := l.getAssert(d.dev, a, p)
	wipe()
	if err := l.err("fido_dev_get_assert", rc); err != nil {
		return nil, err
	}
	if l.assertCount(a) != 1 {
		return nil, fmt.Errorf("fido_dev_get_assert returned %d assertions, want 1", l.assertCount(a))
	}
	n := l.hmacSecretLen(a, 0)
	ptr := l.hmacSecretPtr(a, 0)
	if n == 0 || ptr == nil {
		return nil, nil // Derive reports "no hmac-secret output"
	}
	return append([]byte(nil), unsafe.Slice(ptr, n)...), nil
}

// fido2Available reports whether the fido2 sealer can work here: nil when
// libfido2 loads; else the error says what to install.
func fido2Available() error {
	_, err := loadLibfido2()
	return err
}

// fido2AutoReady is whether --sealer auto may pick fido2 here: libfido2
// loads, stdin is a terminal (the FIDO2 PIN is asked there; a
// non-interactive upgrade keeps falling back as before item 29), and exactly
// one FIDO2 key with a PIN is connected. In a test binary the device probe is
// never run (realFIDO2Guard would panic): fido2 is not chosen.
func fido2AutoReady() error {
	l, err := loadLibfido2()
	if err != nil {
		return err
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return &fallbackError{reason: "stdin is not a terminal, and the FIDO2 PIN is asked there " +
			"(run it in a terminal, or pass --sealer fido2 there)"}
	}
	if !testguard.RealFIDO2Allowed() {
		return &fallbackError{reason: "no FIDO2 device probe in a test binary"}
	}
	return probeOneKeyWithPIN(libfido2Backend{l: l})
}

func notifyStderr(msg string) { fmt.Fprintln(os.Stderr, msg) }

// NewFIDO2Sealer returns the "fido2" sealer for machineID: AES-256-GCM under
// a key derived from a YubiKey FIDO2 hmac-secret (WebAuthn PRF) output via
// libfido2, byte-compatible with the Windows (webauthn.dll) sealer. It
// loads libfido2 but touches no security key; the first Seal creates
// exactly one non-resident credential (RP ID nvolt.local, user = machineID).
func NewFIDO2Sealer(machineID string) (seal.Sealer, error) {
	return NewFIDO2SealerWithCredential(machineID, nil)
}

// NewFIDO2SealerWithCredential is NewFIDO2Sealer reusing an existing
// credential ID (see the Windows version for when that is allowed: only to
// re-seal a blob that just unsealed in the same run; `machine upgrade
// --force` recovery uses NewFIDO2Sealer). A nil credID behaves as
// NewFIDO2Sealer.
func NewFIDO2SealerWithCredential(machineID string, credID []byte) (seal.Sealer, error) {
	l, err := loadLibfido2()
	if err != nil {
		return nil, err
	}
	dev := &libfido2Device{backend: libfido2Backend{l: l}, readPIN: pinentry.ReadFIDO2PIN, notify: notifyStderr, procPIN: &processFIDO2PIN, shared: &processSharedPIN}
	s, err := newFIDO2Sealer(dev, machineID, credID)
	if err != nil {
		return nil, err
	}
	return s, nil
}
