package keyprovider

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/seal"
)

// fakeAuthenticator is a CTAP2 authenticator with hmac-secret, shared by the
// two emulated clients below: every credential has a CredRandom (the
// with-UV one; both clients always verify the user) and the hmac-secret
// output for an hmac-secret salt is HMAC-SHA-256(CredRandom, salt), as the
// CTAP 2.1 spec defines it for one salt.
type fakeAuthenticator struct {
	creds    map[string][]byte // credID -> CredRandom
	rpOf     map[string]string // credID -> RP ID (a credential is scoped to its RP)
	pin      string
	noPIN    bool
	u2fOnly  bool
	nextID   []byte // credential ID of the next MakeCredential (random when nil)
	nextRand []byte // CredRandom of the next MakeCredential (random when nil)

	makeCalls    []string // "rpID|rpName|userName|userHandle hex|rk"
	assertSalts  [][]byte // hmac-secret salts received
	pinsReceived []string
}

func newFakeAuthenticator(pin string) *fakeAuthenticator {
	return &fakeAuthenticator{creds: map[string][]byte{}, rpOf: map[string]string{}, pin: pin}
}

func (a *fakeAuthenticator) add(rpID string, credID, credRandom []byte) {
	a.creds[string(credID)] = append([]byte(nil), credRandom...)
	a.rpOf[string(credID)] = rpID
}

func (a *fakeAuthenticator) makeCredential(rpID string) []byte {
	id, cr := a.nextID, a.nextRand
	if id == nil {
		id = make([]byte, 64)
		rand.Read(id)
	}
	if cr == nil {
		cr = make([]byte, 32)
		rand.Read(cr)
	}
	a.nextID, a.nextRand = nil, nil
	a.add(rpID, id, cr)
	return append([]byte(nil), id...)
}

// hmacSecret is the authenticator side of hmac-secret.
func (a *fakeAuthenticator) hmacSecret(rpID string, credID, hmacSalt []byte) ([]byte, error) {
	cr, ok := a.creds[string(credID)]
	if !ok || a.rpOf[string(credID)] != rpID {
		return nil, &fidoError{op: "fido_dev_get_assert", code: fidoErrNoCredentials, str: "FIDO_ERR_NO_CREDENTIALS"}
	}
	if len(hmacSalt) != 32 {
		return nil, &fidoError{op: "fido_dev_get_assert", code: fidoErrInvalidParameter}
	}
	a.assertSalts = append(a.assertSalts, append([]byte(nil), hmacSalt...))
	m := hmac.New(sha256.New, cr)
	m.Write(hmacSalt)
	return m.Sum(nil), nil
}

// --- the libfido2 client: fake ctapBackend over the authenticator -----------

type fakeCTAPBackend struct {
	auth    *fakeAuthenticator
	devices int // connected keys (default 1 when auth is set)
	openErr error
	opened  int // devices opened
	closed  int // Close calls (each opened device must be closed once)
}

func (b *fakeCTAPBackend) Devices() ([]string, error) {
	n := b.devices
	if n == 0 && b.auth != nil {
		n = 1
	}
	var out []string
	for i := 0; i < n; i++ {
		out = append(out, fmt.Sprintf("fake:%d", i))
	}
	return out, nil
}

func (b *fakeCTAPBackend) Open(string) (ctapDevice, error) {
	if b.openErr != nil {
		return nil, b.openErr
	}
	b.opened++
	return &fakeCTAPDev{a: b.auth, b: b}, nil
}

type fakeCTAPDev struct {
	a      *fakeAuthenticator
	b      *fakeCTAPBackend
	closed bool
}

func (d *fakeCTAPDev) IsFIDO2() bool { return !d.a.u2fOnly }
func (d *fakeCTAPDev) HasPIN() bool  { return !d.a.noPIN }

// Close panics on a second call: every opened device is closed exactly once.
func (d *fakeCTAPDev) Close() {
	if d.closed {
		panic("fake ctap device closed twice")
	}
	d.closed = true
	d.b.closed++
}

func (d *fakeCTAPDev) checkPIN(op string, pin []byte) error {
	d.a.pinsReceived = append(d.a.pinsReceived, string(pin))
	if string(pin) != d.a.pin {
		return &fidoError{op: op, code: fidoErrPINInvalid, str: "FIDO_ERR_PIN_INVALID"}
	}
	return nil
}

func (d *fakeCTAPDev) MakeCredential(rpID, rpName string, userID []byte, userName string, cdh, pin []byte) ([]byte, error) {
	if len(cdh) != 32 {
		return nil, &fidoError{op: "fido_dev_make_cred", code: fidoErrInvalidParameter}
	}
	if err := d.checkPIN("fido_dev_make_cred", pin); err != nil {
		return nil, err
	}
	d.a.makeCalls = append(d.a.makeCalls, fmt.Sprintf("%s|%s|%s|%x", rpID, rpName, userName, userID))
	return d.a.makeCredential(rpID), nil
}

func (d *fakeCTAPDev) GetAssertion(rpID string, credID, cdh, hmacSalt, pin []byte) ([]byte, error) {
	if len(cdh) != 32 {
		return nil, &fidoError{op: "fido_dev_get_assert", code: fidoErrInvalidParameter}
	}
	if err := d.checkPIN("fido_dev_get_assert", pin); err != nil {
		return nil, err
	}
	return d.a.hmacSecret(rpID, credID, hmacSalt)
}

func newTestLibfido2Device(auth *fakeAuthenticator, pins ...string) (*libfido2Device, *int) {
	asked := new(int)
	return &libfido2Device{
		backend: &fakeCTAPBackend{auth: auth},
		readPIN: func() ([]byte, error) {
			if *asked >= len(pins) {
				return nil, errors.New("test: no more PINs")
			}
			p := pins[*asked]
			*asked++
			return []byte(p), nil
		},
		notify: func(string) {},
	}, asked
}

// --- the Windows client: webauthn.dll in PRF mode, emulated -----------------

// webauthnPRFClient emulates what seal_fido2_windows.go's webauthnDevice
// gets from webauthn.dll (no WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG):
// the dll sends the hmac-secret salt SHA-256("WebAuthn PRF" || 0x00 ||
// salt) (webauthn.h). Written out here independently of webauthnPRFSalt.
type webauthnPRFClient struct{ a *fakeAuthenticator }

func (w webauthnPRFClient) Create(rpID, user string) ([]byte, error) {
	uid := sha256.Sum256([]byte("nvolt/fido2/user|" + user)) // as seal_fido2_windows.go
	w.a.makeCalls = append(w.a.makeCalls, fmt.Sprintf("%s|nvolt|%s|%x", rpID, user, uid[:]))
	return w.a.makeCredential(rpID), nil
}

func (w webauthnPRFClient) Derive(credID, salt []byte) ([]byte, error) {
	h := sha256.New()
	h.Write([]byte("WebAuthn PRF\x00"))
	h.Write(salt)
	out, err := w.a.hmacSecret(fido2RPID, credID, h.Sum(nil))
	var fe *fidoError
	if errors.As(err, &fe) && fe.code == fidoErrNoCredentials {
		return nil, fmt.Errorf("WebAuthNAuthenticatorGetAssertion: %w (HRESULT 0x80090011)", errFIDO2CredentialMissing)
	}
	return out, err
}

// --- tests ------------------------------------------------------------------

func TestWebAuthnPRFSalt(t *testing.T) {
	salt := bytes.Repeat([]byte{0xab}, 32)
	want := sha256.Sum256(append([]byte("WebAuthn PRF\x00"), salt...))
	if got := webauthnPRFSalt(salt); !bytes.Equal(got, want[:]) {
		t.Fatalf("webauthnPRFSalt = %x, want %x", got, want)
	}
	// Known answer computed outside Go:
	// python3 -c 'import hashlib;print(hashlib.sha256(b"WebAuthn PRF\0"+bytes(32)).hexdigest())'
	const kat = "4f24c9221e0ed3b764b4558a0d880ecea08117d62f2bdc13ae2c6c3ea662e3a1"
	if got := fmt.Sprintf("%x", webauthnPRFSalt(make([]byte, 32))); got != kat {
		t.Fatalf("webauthnPRFSalt(zero salt) = %s, want %s", got, kat)
	}
}

// TestLibfido2DeviceRoundTrip: the libfido2 path seals and opens through
// fido2Sealer, asks for the PIN once per sealer, and sends the request the
// Windows path sends (RP nvolt.local, same user handle, PRF-transformed
// salt).
func TestLibfido2DeviceRoundTrip(t *testing.T) {
	auth := newFakeAuthenticator("123456")
	dev, asked := newTestLibfido2Device(auth, "123456")
	s, err := newFIDO2Sealer(dev, "m-29", nil)
	if err != nil {
		t.Fatal(err)
	}
	seed := fido2Seed()
	blob, err := seal.SealSeed(s, seed)
	if err != nil {
		t.Fatal(err)
	}
	if *asked != 1 {
		t.Fatalf("PIN asked %d times for one Seal (create + derive), want 1", *asked)
	}
	if fb := dev.backend.(*fakeCTAPBackend); fb.opened != 2 || fb.closed != 2 {
		t.Fatalf("Seal opened %d and closed %d devices, want 2 and 2 (one per create/derive)", fb.opened, fb.closed)
	}
	uid := sha256.Sum256([]byte("nvolt/fido2/user|m-29"))
	if want := fmt.Sprintf("nvolt.local|nvolt|m-29|%x", uid[:]); len(auth.makeCalls) != 1 || auth.makeCalls[0] != want {
		t.Fatalf("MakeCredential calls %v, want [%s]", auth.makeCalls, want)
	}
	_, payload, _ := seal.DecodeBlob(blob)
	_, salt, _, _ := fido2Parts(t, payload)
	if len(auth.assertSalts) != 1 || !bytes.Equal(auth.assertSalts[0], webauthnPRFSalt(salt)) {
		t.Fatalf("hmac-secret salt sent %x, want the PRF transform of the payload salt", auth.assertSalts)
	}
	if bytes.Equal(auth.assertSalts[0], salt) {
		t.Fatal("raw salt sent: the Windows path (PRF mode) would derive another key")
	}

	// A new process (new sealer, new device) opens it with the PIN.
	dev2, _ := newTestLibfido2Device(auth, "123456")
	o, _ := newFIDO2Sealer(dev2, "m-29", nil)
	got, err := seal.UnsealSeed(o, blob)
	if err != nil || !bytes.Equal(got, seed) {
		t.Fatalf("unseal: %v", err)
	}
}

// TestFIDO2CrossPlatformLive: with random inputs, a blob sealed by either
// client opens with the other (bound and unbound).
func TestFIDO2CrossPlatformLive(t *testing.T) {
	auth := newFakeAuthenticator("4321")
	mk := map[string]func() hmacSecretDevice{
		"windows":  func() hmacSecretDevice { return webauthnPRFClient{auth} },
		"libfido2": func() hmacSecretDevice { d, _ := newTestLibfido2Device(auth, "4321", "4321"); return d },
	}
	seed := fido2Seed()
	fp, err := seal.PQFingerprint(seed)
	if err != nil {
		t.Fatal(err)
	}
	b := seal.Binding{MachineID: "m-x", PQFingerprint: fp}
	for _, from := range []string{"windows", "libfido2"} {
		for _, to := range []string{"windows", "libfido2"} {
			s, _ := newFIDO2Sealer(mk[from](), "m-x", nil)
			blob, err := seal.SealSeed(s, seed)
			if err != nil {
				t.Fatal(err)
			}
			bound, err := seal.SealSeedBound(s, seed, b)
			if err != nil {
				t.Fatal(err)
			}
			o, _ := newFIDO2Sealer(mk[to](), "m-x", nil)
			if got, err := seal.UnsealSeed(o, blob); err != nil || !bytes.Equal(got, seed) {
				t.Errorf("%s -> %s unbound: %v", from, to, err)
			}
			if got, err := seal.UnsealSeedBound(o, bound, b); err != nil || !bytes.Equal(got, seed) {
				t.Errorf("%s -> %s bound: %v", from, to, err)
			}
		}
	}
}

func TestLibfido2DeviceErrors(t *testing.T) {
	seed := fido2Seed()

	// No PIN on the key: refused before any credential is made.
	auth := newFakeAuthenticator("")
	auth.noPIN = true
	dev, asked := newTestLibfido2Device(auth, "x")
	s, _ := newFIDO2Sealer(dev, "m", nil)
	if _, err := s.Seal(seed); err == nil || !strings.Contains(err.Error(), "ykman fido access change-pin") {
		t.Fatalf("no PIN: %v", err)
	}
	if *asked != 0 || len(auth.makeCalls) != 0 {
		t.Fatal("no-PIN key: PIN asked or credential made")
	}

	// U2F-only key.
	auth = newFakeAuthenticator("1234")
	auth.u2fOnly = true
	dev, _ = newTestLibfido2Device(auth, "1234")
	s, _ = newFIDO2Sealer(dev, "m", nil)
	if _, err := s.Seal(seed); err == nil || !strings.Contains(err.Error(), "FIDO2") {
		t.Fatalf("U2F-only: %v", err)
	}

	// No key / two keys.
	s, _ = newFIDO2Sealer(&libfido2Device{backend: &fakeCTAPBackend{}, readPIN: nil, notify: func(string) {}}, "m", nil)
	if _, err := s.Seal(seed); err == nil || !strings.Contains(err.Error(), "no FIDO2 security key found") {
		t.Fatalf("no key: %v", err)
	}
	if runtime.GOOS == "linux" && !strings.Contains(fido2UdevHint(), "70-u2f.rules") {
		t.Fatal("Linux hint lacks the udev rules")
	}
	s, _ = newFIDO2Sealer(&libfido2Device{backend: &fakeCTAPBackend{auth: newFakeAuthenticator("1"), devices: 2}, notify: func(string) {}}, "m", nil)
	if _, err := s.Seal(seed); err == nil || !strings.Contains(err.Error(), "leave only the one") {
		t.Fatalf("two keys: %v", err)
	}

	// Wrong PIN twice, then right: three prompts, sealing works.
	auth = newFakeAuthenticator("1234")
	dev, asked = newTestLibfido2Device(auth, "0000", "1111", "1234")
	s, _ = newFIDO2Sealer(dev, "m", nil)
	if _, err := s.Seal(seed); err != nil || *asked != 3 {
		t.Fatalf("PIN retry: %v (asked %d)", err, *asked)
	}
	// Three wrong PINs: stops (the key would block the PIN), wrong-PIN error.
	auth = newFakeAuthenticator("1234")
	dev, asked = newTestLibfido2Device(auth, "0", "1", "2", "3")
	s, _ = newFIDO2Sealer(dev, "m", nil)
	if _, err := s.Seal(seed); err == nil || !strings.Contains(err.Error(), "wrong FIDO2 PIN") || *asked != 3 {
		t.Fatalf("3 wrong PINs: %v (asked %d)", err, *asked)
	}

	// Credential gone (key reset / other key): unrecoverable, as on Windows.
	auth = newFakeAuthenticator("1234")
	dev, _ = newTestLibfido2Device(auth, "1234", "1234")
	s, _ = newFIDO2Sealer(dev, "m", nil)
	blob, err := seal.SealSeed(s, seed)
	if err != nil {
		t.Fatal(err)
	}
	other := newFakeAuthenticator("1234")
	dev, _ = newTestLibfido2Device(other, "1234")
	o, _ := newFIDO2Sealer(dev, "m", nil)
	_, err = seal.UnsealSeed(o, blob)
	if err == nil || !errors.Is(err, errFIDO2CredentialMissing) || !strings.Contains(err.Error(), "unrecoverable") {
		t.Fatalf("missing credential: %v", err)
	}
}

func TestFIDO2CTAPErrorMapping(t *testing.T) {
	for _, c := range []struct {
		code int
		want string
	}{
		{fidoErrNoCredentials, "credential not found"},
		{fidoErrInvalidCredential, "credential not found"},
		{fidoErrPINBlocked, "blocked"},
		{fidoErrPINAuthBlocked, "re-insert"},
		{fidoErrPINNotSet, "change-pin"},
		{fidoErrActionTimeout, "cancelled or timed out"},
		{fidoErrKeepaliveCancel, "cancelled or timed out"},
		{fidoErrUnsupportedExt, "does not support"},
		{fidoErrKeyStoreFull, "no room"},
		{fidoErrRX, "lost contact"},
		{0x7f, "libfido2 error 127"},
	} {
		err := fido2CTAPError("op", &fidoError{op: "f", code: c.code})
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("code %#x: %q lacks %q", c.code, err, c.want)
		}
		if missing := errors.Is(err, errFIDO2CredentialMissing); missing != (c.code == fidoErrNoCredentials || c.code == fidoErrInvalidCredential) {
			t.Errorf("code %#x: credential-missing = %v", c.code, missing)
		}
	}
}

func TestLibfido2Candidates(t *testing.T) {
	// The darwin/linux lists are joined and checked with the host's
	// path/filepath, so on Windows they have backslashes and "/opt/x" is not
	// absolute: nothing to check there (the Windows list is
	// TestLibfido2CandidatesWindows, on every OS).
	if runtime.GOOS == "windows" {
		t.Skip("libfido2 candidates are for darwin/linux and use the host's path/filepath")
	}
	cands := func(goos, env string) []string {
		t.Helper()
		c, err := libfido2Candidates(goos, env)
		if err != nil {
			t.Fatalf("libfido2Candidates(%s, %q): %v", goos, env, err)
		}
		return c
	}
	mac := cands("darwin", "")
	for _, want := range []string{"/opt/homebrew/lib/libfido2.1.dylib", "/usr/local/lib/libfido2.1.dylib", "/opt/local/lib/libfido2.1.dylib"} {
		if !containsStr(mac, want) {
			t.Errorf("darwin candidates lack %s: %v", want, mac)
		}
	}
	// macOS: absolute paths only (dyld would search the current directory
	// for a bare name).
	for _, c := range mac {
		if !strings.HasPrefix(c, "/") {
			t.Errorf("darwin candidate %q is not absolute", c)
		}
	}
	lin := cands("linux", "")
	for _, want := range []string{"/usr/lib/x86_64-linux-gnu/libfido2.so.1", "/usr/lib/aarch64-linux-gnu/libfido2.so.1",
		"/usr/lib64/libfido2.so.1", "/lib/x86_64-linux-gnu/libfido2.so.1", "libfido2.so.1"} {
		if !containsStr(lin, want) {
			t.Errorf("linux candidates lack %s: %v", want, lin)
		}
	}
	if lin[len(lin)-1] != "libfido2.so.1" {
		t.Errorf("bare soname must come last on Linux: %v", lin)
	}
	if got := cands("linux", "/opt/x/libfido2.so.1"); len(got) != 1 || got[0] != "/opt/x/libfido2.so.1" {
		t.Errorf("LIBFIDO2_PATH file: %v", got)
	}
	dir := t.TempDir()
	if got := cands("darwin", dir); len(got) != 2 || got[0] != filepath.Join(dir, "libfido2.1.dylib") {
		t.Errorf("LIBFIDO2_PATH dir: %v", got)
	}
	for _, rel := range []string{"libfido2.dylib", "./libfido2.1.dylib", "lib/libfido2.so.1"} {
		for _, goos := range []string{"darwin", "linux"} {
			if _, err := libfido2Candidates(goos, rel); err == nil || !strings.Contains(err.Error(), "absolute") {
				t.Errorf("%s LIBFIDO2_PATH=%q: %v, want refused", goos, rel, err)
			}
		}
	}
	if !strings.Contains(libfido2InstallHint("darwin"), "brew install libfido2") ||
		!strings.Contains(libfido2InstallHint("linux"), "apt install libfido2-1") ||
		!strings.Contains(libfido2InstallHint("linux"), "udev") {
		t.Error("install hints")
	}
}

func containsStr(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// --- fixed cross-platform vectors (testdata/fido2/cross-v1.json) ------------

// fido2CrossVectors mirrors testdata/fido2/README.md.
type fido2CrossVectors struct {
	Schema        string `json:"schema"`
	TestOnly      bool   `json:"test_only"`
	Description   string `json:"description"`
	RPID          string `json:"rp_id"`
	MachineID     string `json:"machine_id"`
	CredentialID  string `json:"credential_id_b64"`
	CredRandom    string `json:"cred_random_b64"`
	Seed          string `json:"seed_b64"`
	PQFingerprint string `json:"pq_fingerprint"`
	Vectors       []struct {
		Name       string `json:"name"`
		SealedBy   string `json:"sealed_by"`
		Bound      bool   `json:"bound"`
		Salt       string `json:"salt_b64"`
		Nonce      string `json:"nonce_b64"`
		HMACSalt   string `json:"hmac_secret_salt_b64"`
		HMACOutput string `json:"hmac_secret_output_b64"`
		Blob       string `json:"blob_b64"`
	} `json:"vectors"`
}

const fido2CrossVectorFile = "cross-v1.json"

func fido2VectorPath(t *testing.T) string {
	t.Helper()
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..", "testdata", "fido2", fido2CrossVectorFile)
}

func b64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("base64 %q: %v", s, err)
	}
	return b
}

// crossClients returns the Windows-path and libfido2-path devices over one
// fake authenticator holding the vector credential.
func crossClients(credID, credRandom []byte) map[string]func() hmacSecretDevice {
	return map[string]func() hmacSecretDevice{
		"windows-webauthn-prf": func() hmacSecretDevice {
			a := newFakeAuthenticator("")
			a.add(fido2RPID, credID, credRandom)
			return webauthnPRFClient{a}
		},
		"libfido2": func() hmacSecretDevice {
			a := newFakeAuthenticator("123456")
			a.add(fido2RPID, credID, credRandom)
			d, _ := newTestLibfido2Device(a, "123456")
			return d
		},
	}
}

// TestFIDO2CrossVectors: every committed vector opens with both clients,
// both clients compute the recorded hmac-secret salt and output, and
// re-sealing with the recorded salt and nonce through EITHER client gives
// the recorded blob byte for byte. A change on either path that would break
// Windows <-> macOS/Linux sealed seeds fails here.
func TestFIDO2CrossVectors(t *testing.T) {
	raw, err := os.ReadFile(fido2VectorPath(t))
	if err != nil {
		t.Fatal(err)
	}
	var v fido2CrossVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if v.Schema != "nvolt-fido2-cross/1" || !v.TestOnly || v.RPID != fido2RPID || len(v.Vectors) != 4 {
		t.Fatalf("vector header: %q test_only=%v rp=%q n=%d", v.Schema, v.TestOnly, v.RPID, len(v.Vectors))
	}
	credID, credRandom, seed := b64(t, v.CredentialID), b64(t, v.CredRandom), b64(t, v.Seed)
	binding := seal.Binding{MachineID: v.MachineID, PQFingerprint: v.PQFingerprint}
	clients := crossClients(credID, credRandom)
	sealedBy := map[string]bool{}
	for _, vec := range v.Vectors {
		sealedBy[vec.SealedBy] = true
		salt, nonce, blob := b64(t, vec.Salt), b64(t, vec.Nonce), b64(t, vec.Blob)
		if hs := webauthnPRFSalt(salt); !bytes.Equal(hs, b64(t, vec.HMACSalt)) {
			t.Errorf("%s: hmac-secret salt %x, vector %s", vec.Name, hs, vec.HMACSalt)
		}
		for cname, mk := range clients {
			dev := mk()
			out, err := dev.Derive(credID, salt)
			if err != nil || !bytes.Equal(out, b64(t, vec.HMACOutput)) {
				t.Errorf("%s via %s: hmac-secret output %x (%v), vector %s", vec.Name, cname, out, err, vec.HMACOutput)
			}
			o, _ := newFIDO2Sealer(mk(), v.MachineID, nil)
			var got []byte
			if vec.Bound {
				got, err = seal.UnsealSeedBound(o, blob, binding)
			} else {
				got, err = seal.UnsealSeed(o, blob)
			}
			if err != nil || !bytes.Equal(got, seed) {
				t.Errorf("%s (sealed by %s) does not open via %s: %v", vec.Name, vec.SealedBy, cname, err)
			}
			s, _ := newFIDO2Sealer(mk(), v.MachineID, credID)
			s.rand = bytes.NewReader(append(append([]byte{}, salt...), nonce...))
			var again []byte
			if vec.Bound {
				again, err = seal.SealSeedBound(s, seed, binding)
			} else {
				again, err = seal.SealSeed(s, seed)
			}
			if err != nil || !bytes.Equal(again, blob) {
				t.Errorf("%s: re-sealing via %s with the vector salt/nonce differs (%v)", vec.Name, cname, err)
			}
		}
	}
	if !sealedBy["windows-webauthn-prf"] || !sealedBy["libfido2"] {
		t.Errorf("vectors must include blobs sealed by both paths: %v", sealedBy)
	}
}

// TestGenerateFIDO2CrossVectors writes testdata/fido2/cross-v1.json when
// NVOLT_GEN_FIDO2_VECTORS=1 and the file does not exist (never overwrites:
// the file is pinned in internal/compat).
func TestGenerateFIDO2CrossVectors(t *testing.T) {
	if os.Getenv("NVOLT_GEN_FIDO2_VECTORS") != "1" {
		t.Skip("set NVOLT_GEN_FIDO2_VECTORS=1 to write missing vectors")
	}
	path := fido2VectorPath(t)
	if _, err := os.Stat(path); err == nil {
		t.Skip(path + " exists; never overwritten")
	}
	det := func(label string, n int) []byte {
		var out []byte
		for i := 0; len(out) < n; i++ {
			h := sha256.Sum256([]byte(fmt.Sprintf("nvolt fido2 cross vector|%s|%d", label, i)))
			out = append(out, h[:]...)
		}
		return out[:n]
	}
	credID, credRandom, seed := det("credential_id", 64), det("cred_random", 32), det("seed", 64)
	fp, err := seal.PQFingerprint(seed)
	if err != nil {
		t.Fatal(err)
	}
	const machineID = "a1b2c3d4-fido2-vector"
	binding := seal.Binding{MachineID: machineID, PQFingerprint: fp}
	enc := base64.StdEncoding.EncodeToString
	type vec = map[string]any
	var vecs []vec
	clients := crossClients(credID, credRandom)
	for _, c := range []struct {
		name, by string
		bound    bool
	}{
		{"windows-unbound", "windows-webauthn-prf", false},
		{"libfido2-unbound", "libfido2", false},
		{"windows-bound", "windows-webauthn-prf", true},
		{"libfido2-bound", "libfido2", true},
	} {
		salt, nonce := det(c.name+"|salt", 32), det(c.name+"|nonce", 12)
		s, _ := newFIDO2Sealer(clients[c.by](), machineID, credID)
		s.rand = bytes.NewReader(append(append([]byte{}, salt...), nonce...))
		var blob []byte
		if c.bound {
			blob, err = seal.SealSeedBound(s, seed, binding)
		} else {
			blob, err = seal.SealSeed(s, seed)
		}
		if err != nil {
			t.Fatal(err)
		}
		hs := webauthnPRFSalt(salt)
		m := hmac.New(sha256.New, credRandom)
		m.Write(hs)
		vecs = append(vecs, vec{
			"name": c.name, "sealed_by": c.by, "bound": c.bound,
			"salt_b64": enc(salt), "nonce_b64": enc(nonce),
			"hmac_secret_salt_b64": enc(hs), "hmac_secret_output_b64": enc(m.Sum(nil)),
			"blob_b64": enc(blob),
		})
	}
	doc := vec{
		"schema":    "nvolt-fido2-cross/1",
		"test_only": true,
		"description": "TEST ONLY — the authenticator secret and seed are public. fido2 sealer blobs sealed by the " +
			"Windows path (webauthn.dll PRF mode, emulated) and by the libfido2 path (macOS/Linux) over one fake " +
			"authenticator; each must open with the other. See testdata/fido2/README.md.",
		"rp_id": fido2RPID, "machine_id": machineID,
		"credential_id_b64": enc(credID), "cred_random_b64": enc(credRandom),
		"seed_b64": enc(seed), "pq_fingerprint": fp,
		"vectors": vecs,
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(out, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("wrote %s", path)
}

// TestLibfido2PINWipedAfterUse (review item 29, minor 3): the FIDO2 PIN is
// kept only within one Seal/Unseal and wiped when it returns, success
// included; the next operation asks again.
func TestLibfido2PINWipedAfterUse(t *testing.T) {
	auth := newFakeAuthenticator("246810")
	var given [][]byte
	dev := &libfido2Device{
		backend: &fakeCTAPBackend{auth: auth},
		readPIN: func() ([]byte, error) {
			b := []byte("246810")
			given = append(given, b)
			return b, nil
		},
		notify: func(string) {},
	}
	s, _ := newFIDO2Sealer(dev, "m-pin", nil)
	blob, err := seal.SealSeed(s, fido2Seed())
	if err != nil {
		t.Fatal(err)
	}
	if len(given) != 1 {
		t.Fatalf("PIN asked %d times for one Seal, want 1", len(given))
	}
	if dev.pin != nil || !bytes.Equal(given[0], make([]byte, 6)) {
		t.Fatalf("PIN not wiped after a successful Seal: kept=%q buffer=%q", dev.pin, given[0])
	}
	if _, err := seal.UnsealSeed(s, blob); err != nil {
		t.Fatal(err)
	}
	if len(given) != 2 || dev.pin != nil || !bytes.Equal(given[1], make([]byte, 6)) {
		t.Fatalf("Unseal: PIN asked %d times (want 2 in total), kept=%q", len(given), dev.pin)
	}
}

// TestProbeOneKeyWithPIN (review item 29, minor 4): --sealer auto picks
// fido2 on macOS/Linux only with exactly one FIDO2 key that has a PIN.
func TestProbeOneKeyWithPIN(t *testing.T) {
	ok := newFakeAuthenticator("1234")
	noPIN := newFakeAuthenticator("")
	noPIN.noPIN = true
	u2f := newFakeAuthenticator("1234")
	u2f.u2fOnly = true
	for _, c := range []struct {
		name string
		b    *fakeCTAPBackend
		want string
	}{
		{"one key with PIN", &fakeCTAPBackend{auth: ok}, ""},
		{"no key", &fakeCTAPBackend{}, "no FIDO2 security key is connected"},
		{"two keys", &fakeCTAPBackend{auth: ok, devices: 2}, "2 FIDO security keys"},
		{"no PIN", &fakeCTAPBackend{auth: noPIN}, "no FIDO2 PIN"},
		{"U2F only", &fakeCTAPBackend{auth: u2f}, "does not support FIDO2"},
		{"open fails", &fakeCTAPBackend{auth: ok, openErr: errors.New("permission denied")}, "cannot open"},
	} {
		err := probeOneKeyWithPIN(c.b)
		if c.want == "" {
			if err != nil {
				t.Errorf("%s: %v", c.name, err)
			}
		} else if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
		if c.b.opened != c.b.closed {
			t.Errorf("%s: opened %d, closed %d", c.name, c.b.opened, c.b.closed)
		}
	}
	if len(ok.makeCalls) != 0 || len(ok.pinsReceived) != 0 {
		t.Fatal("the probe made a credential or sent a PIN")
	}
}

// TestFIDO2AutoReadyInTests: the auto probe never reaches a device from a
// test binary (no panic, fido2 not chosen) on any OS but Windows.
func TestFIDO2AutoReadyInTests(t *testing.T) {
	t.Setenv("NVOLT_TEST_REAL_FIDO2", "")
	t.Setenv(fido2DirectEnv, "") // Windows: the default webauthn.dll path
	err := fido2AutoReady()
	if runtime.GOOS == "windows" {
		if err != nil {
			t.Fatalf("Windows: %v", err)
		}
		return
	}
	if err == nil {
		t.Fatal("fido2AutoReady chose fido2 in a test binary")
	}
}
