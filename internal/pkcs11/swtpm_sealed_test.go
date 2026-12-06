//go:build linux && (pkcs11 || tpm_static)

package pkcs11

// rc2 item 24 B: the built-in module's token key is TPM-sealed under the PIN
// (build/pkcs11/patches/tpm-sealed-key.c). These swtpm tests check, on a
// fresh token store each:
//   - the token reports the sealed model and no legacy flag; a wrong PIN is
//     refused BY THE TPM (its dictionary-attack counter rises);
//   - set-PIN re-seals: old PIN refused, new PIN works after a reload, the
//     SO PIN follows, the keys still work;
//   - the TPM lockout is reached (maxTries lowered for the test) and then
//     even the right PIN is refused with CKR_PIN_LOCKED;
//   - an empty PIN (pin_mode none) initializes the token, objects persist
//     across a reload and open without a login;
//   - a copied store is useless on another TPM, even with the right PIN;
//   - no downgrade: a migrated store whose software PIN field holds a valid
//     legacy verifier still refuses that PIN (the legacy check is never
//     reached once the marker is set).
// The TPM's counters are read with tpm2-tools between module sessions (swtpm
// serves one client at a time).

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const swtpmTCTI = "swtpm:host=127.0.0.1,port=2321"

// tpmLockoutCounter is TPM2_PT_LOCKOUT_COUNTER of the test swtpm.
func tpmLockoutCounter(t *testing.T) int {
	t.Helper()
	out, err := exec.Command("tpm2_getcap", "-T", swtpmTCTI, "properties-variable").CombinedOutput()
	if err != nil {
		t.Fatalf("tpm2_getcap: %v\n%s", err, out)
	}
	m := regexp.MustCompile(`TPM2_PT_LOCKOUT_COUNTER:\s*(0x[0-9a-fA-F]+)`).FindSubmatch(out)
	if m == nil {
		t.Fatalf("no lockout counter in:\n%s", out)
	}
	n, err := strconv.ParseInt(string(m[1]), 0, 32)
	if err != nil {
		t.Fatal(err)
	}
	return int(n)
}

func tpmDictionaryLockout(t *testing.T, args ...string) {
	t.Helper()
	out, err := exec.Command("tpm2_dictionarylockout", append([]string{"-T", swtpmTCTI}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("tpm2_dictionarylockout %v: %v\n%s", args, err, out)
	}
}

func needTPMTools(t *testing.T) {
	t.Helper()
	for _, b := range []string{"tpm2_getcap", "tpm2_dictionarylockout"} {
		if _, err := exec.LookPath(b); err != nil {
			t.Skipf("%s not installed", b)
		}
	}
}

// sealedStore makes a fresh store, initializes it with pin (C_InitToken +
// C_InitPIN) and returns the module path, label and store dir.
func sealedStore(t *testing.T, pin string) (path, label, store string) {
	t.Helper()
	path, label = swtpmFreshStore(t)
	store = os.Getenv("WOLFPKCS11_TOKEN_PATH")
	m, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	if inited, err := m.EnsureTokenInitialized(label, pin, nil); err != nil || !inited {
		t.Fatalf("EnsureTokenInitialized(%q): inited=%v err=%v", pin, inited, err)
	}
	id, err := m.TokenIdentity(label)
	if err != nil {
		t.Fatal(err)
	}
	if id.Model != SealedWolfModel || id.LegacyPINScheme() {
		t.Fatalf("fresh token: model %q flags %#x, want %q without a legacy flag", id.Model, id.Flags, SealedWolfModel)
	}
	return path, label, store
}

// withSession opens the module and a RW session for fn, then closes both.
func withSession(t *testing.T, path, label string, fn func(m *Module, s *Session)) {
	t.Helper()
	m, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	s, err := m.OpenSessionRW(label)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	fn(m, s)
}

func aesRoundTrip(t *testing.T, s *Session, label string, want []byte) []byte {
	t.Helper()
	key, found, err := s.FindSecretKey(label)
	if err != nil || !found {
		t.Fatalf("FindSecretKey(%s): found=%v err=%v", label, found, err)
	}
	iv := make([]byte, 12)
	ct, err := s.EncryptAESGCM(key, iv, nil, []byte("item24-sealed"))
	if err != nil {
		t.Fatal(err)
	}
	if want != nil && !bytes.Equal(ct, want) {
		t.Fatal("the AES key changed across the reload")
	}
	return ct
}

func TestSwtpmSealedPINAndSetPIN(t *testing.T) {
	needTPMTools(t)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	const pin, newPIN = "seal-1234", "seal-5678"
	path, label, _ := sealedStore(t, pin)

	var ct []byte
	withSession(t, path, label, func(m *Module, s *Session) {
		if err := s.Login(pin); err != nil {
			t.Fatal(err)
		}
		if _, err := s.GenerateAESKey("item24-aes", 256); err != nil {
			t.Fatal(err)
		}
		ct = aesRoundTrip(t, s, "item24-aes", nil)
	})

	before := tpmLockoutCounter(t)
	withSession(t, path, label, func(m *Module, s *Session) {
		if err := s.Login("wrong-pin"); err == nil || !strings.Contains(err.Error(), "CKR_PIN_INCORRECT") {
			t.Fatalf("wrong PIN: %v, want CKR_PIN_INCORRECT", err)
		}
	})
	if after := tpmLockoutCounter(t); after != before+1 {
		t.Fatalf("TPM lockout counter %d -> %d: the wrong PIN was not checked by the TPM", before, after)
	}
	tpmDictionaryLockout(t, "-c") // clear for the next tests

	withSession(t, path, label, func(m *Module, s *Session) {
		_ = s.Close()
		so, err := m.ChangePIN(label, pin, newPIN)
		if err != nil || !so {
			t.Fatalf("ChangePIN: so=%v err=%v", so, err)
		}
	})
	withSession(t, path, label, func(m *Module, s *Session) {
		if err := s.Login(pin); err == nil {
			t.Fatal("the old PIN still works after set-pin")
		}
		if err := s.Login(newPIN); err != nil {
			t.Fatalf("new PIN after reload: %v", err)
		}
		aesRoundTrip(t, s, "item24-aes", ct)
		_ = s.logoutRaw()
		_ = s.Close()
		so := &Session{m: m, slot: s.slot}
		if err := so.reopen(true); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = so.Close() }()
		if rv := so.loginAs(CKU_SO, newPIN); rv != CKR_OK {
			t.Fatalf("SO login with the new PIN: %s", rv)
		}
	})
	tpmDictionaryLockout(t, "-c")
}

func TestSwtpmSealedLockout(t *testing.T) {
	needTPMTools(t)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	const pin = "seal-lock"
	path, label, _ := sealedStore(t, pin)
	tpmDictionaryLockout(t, "-c")
	tpmDictionaryLockout(t, "-s", "-n", "2", "-t", "600", "-l", "1")
	t.Cleanup(func() {
		tpmDictionaryLockout(t, "-s", "-n", "1000", "-t", "1", "-l", "1")
		tpmDictionaryLockout(t, "-c")
	})
	for i := 0; i < 2; i++ {
		withSession(t, path, label, func(m *Module, s *Session) {
			if err := s.Login("wrong"); err == nil || !strings.Contains(err.Error(), "CKR_PIN_INCORRECT") {
				t.Fatalf("wrong PIN #%d: %v", i+1, err)
			}
		})
	}
	if n := tpmLockoutCounter(t); n != 2 {
		t.Fatalf("lockout counter %d, want 2", n)
	}
	withSession(t, path, label, func(m *Module, s *Session) {
		if err := s.Login(pin); err == nil || !strings.Contains(err.Error(), "CKR_PIN_LOCKED") {
			t.Fatalf("right PIN in TPM lockout: %v, want CKR_PIN_LOCKED", err)
		}
	})
}

func TestSwtpmSealedEmptyPIN(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	path, label, _ := sealedStore(t, "")
	var ct []byte
	withSession(t, path, label, func(m *Module, s *Session) {
		if s.LoginRequired() {
			t.Fatal("an empty-PIN token must not require a login")
		}
		if err := s.Login(""); err != nil {
			t.Fatalf("empty-PIN login: %v", err)
		}
		if _, err := s.GenerateAESKey("item24-empty", 256); err != nil {
			t.Fatalf("GenerateAESKey without login: %v", err)
		}
		ct = aesRoundTrip(t, s, "item24-empty", nil)
	})
	// Reload: the token key is unsealed with the empty authValue at
	// C_Initialize, the object is still there and the same key.
	withSession(t, path, label, func(m *Module, s *Session) {
		if err := s.Login(""); err != nil {
			t.Fatalf("empty-PIN login after reload: %v", err)
		}
		aesRoundTrip(t, s, "item24-empty", ct)
	})
	// Review fix 6: the empty-PIN blob keeps noDA, so it still opens while
	// the TPM is in DA lockout (caused here by a wrong PIN on another store).
	if _, err := exec.LookPath("tpm2_dictionarylockout"); err != nil {
		return
	}
	emptyStore := os.Getenv("WOLFPKCS11_TOKEN_PATH")
	tpmDictionaryLockout(t, "-c")
	tpmDictionaryLockout(t, "-s", "-n", "1", "-t", "600", "-l", "1")
	t.Cleanup(func() {
		tpmDictionaryLockout(t, "-s", "-n", "1000", "-t", "1", "-l", "1")
		tpmDictionaryLockout(t, "-c")
	})
	pPath, pLabel, _ := sealedStore(t, "seal-other")
	withSession(t, pPath, pLabel, func(m *Module, s *Session) {
		if err := s.Login("wrong"); err == nil {
			t.Fatal("wrong PIN accepted")
		}
	})
	withSession(t, pPath, pLabel, func(m *Module, s *Session) {
		if err := s.Login("seal-other"); err == nil || !strings.Contains(err.Error(), "CKR_PIN_LOCKED") {
			t.Fatalf("the TPM should be in DA lockout now: %v", err)
		}
	})
	t.Setenv("WOLFPKCS11_TOKEN_PATH", emptyStore)
	withSession(t, path, label, func(m *Module, s *Session) {
		if err := s.Login(""); err != nil {
			t.Fatalf("empty-PIN token during a TPM DA lockout: %v", err)
		}
		aesRoundTrip(t, s, "item24-empty", ct)
	})
}

// startSecondSwtpm starts another swtpm (fresh state) on port and returns a stop func.
func startSecondSwtpm(t *testing.T, port int) {
	t.Helper()
	if _, err := exec.LookPath("swtpm"); err != nil {
		t.Skip("swtpm not installed")
	}
	dir := t.TempDir()
	cmd := exec.Command("swtpm", "socket", "--tpm2", "--tpmstate", "dir="+dir,
		"--server", fmt.Sprintf("type=tcp,port=%d", port), "--ctrl", fmt.Sprintf("type=tcp,port=%d", port+1),
		"--flags", "not-need-init,startup-clear")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	for i := 0; i < 50; i++ {
		if c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("second swtpm did not start")
}

func copyDir(t *testing.T, src, dst string) {
	t.Helper()
	if err := os.MkdirAll(dst, 0o700); err != nil {
		t.Fatal(err)
	}
	ents, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dst, e.Name()), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSwtpmSealedCopiedStoreOtherTPM(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip()
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	const pin = "seal-copy"
	path, label, store := sealedStore(t, pin)
	withSession(t, path, label, func(m *Module, s *Session) {
		if err := s.Login(pin); err != nil {
			t.Fatal(err)
		}
		if _, err := s.GenerateAESKey("item24-copy", 256); err != nil {
			t.Fatal(err)
		}
	})
	cp := filepath.Join(t.TempDir(), "copy")
	copyDir(t, store, cp)

	startSecondSwtpm(t, 2331)
	t.Setenv("TPM2_SWTPM_PORT", "2331")
	t.Setenv("WOLFPKCS11_TOKEN_PATH", cp)
	m, err := Open(path)
	if err != nil {
		t.Logf("module on the other TPM refuses the copied store at open: %v", err)
		return
	}
	defer func() { _ = m.Close() }()
	s, err := m.OpenSessionRW(label)
	if err != nil {
		t.Logf("other TPM: no session on the copied store: %v", err)
		return
	}
	defer func() { _ = s.Close() }()
	if err := s.Login(pin); err == nil {
		t.Fatal("the copied store opened on another TPM with the right PIN")
	} else {
		t.Logf("other TPM, right PIN: %v (expected: the sealed key does not load under another SRK)", err)
	}
}

// tokenRecordUserPin locates the user PIN field of a token record:
// label[32], soPin (u32 len + 32), soPinSeed[16], soFailed (4), two times
// (8 each), userPin (u32 len + 32), userPinSeed[16].
const tokenUserPinLenOff = 32 + 4 + 32 + 16 + 4 + 8 + 8

func TestSwtpmSealedNoDowngrade(t *testing.T) {
	needTPMTools(t)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	path, label, store := sealedStore(t, "seal-orig")
	rec := filepath.Join(store, "wp11_token_0000000000000001")
	b, err := os.ReadFile(rec)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) < tokenUserPinLenOff+4+32 {
		t.Fatalf("token record too short: %d", len(b))
	}
	l := b[tokenUserPinLenOff : tokenUserPinLenOff+4]
	if binary.LittleEndian.Uint32(l) != 32 && binary.BigEndian.Uint32(l) != 32 {
		t.Fatalf("unexpected token record layout at %d: % x", tokenUserPinLenOff, l)
	}
	// A valid legacy (Windows SHA-256) verifier for "legacy-9999". If the
	// module ran the legacy check on this marked store, that PIN would log
	// in (the store has no objects to fail decoding).
	h := sha256.Sum256([]byte("legacy-9999"))
	copy(b[tokenUserPinLenOff+4:], h[:])
	if err := os.WriteFile(rec, b, 0o600); err != nil {
		t.Fatal(err)
	}
	before := tpmLockoutCounter(t)
	withSession(t, path, label, func(m *Module, s *Session) {
		if err := s.Login("legacy-9999"); err == nil || !strings.Contains(err.Error(), "CKR_PIN_INCORRECT") {
			t.Fatalf("legacy verifier on a migrated store: %v, want CKR_PIN_INCORRECT from the TPM", err)
		}
		if err := s.Login("seal-orig"); err != nil {
			t.Fatalf("the real PIN after the tampered field: %v", err)
		}
	})
	if after := tpmLockoutCounter(t); after != before+1 {
		t.Fatalf("lockout counter %d -> %d: the PIN was not checked by the TPM", before, after)
	}
	tpmDictionaryLockout(t, "-c")
}

// tpmBusRecorder is a TCP proxy in front of the test swtpm that records every
// byte sent to the TPM (the "bus").
type tpmBusRecorder struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (r *tpmBusRecorder) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.buf.Write(p)
}

func (r *tpmBusRecorder) bytes() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return bytes.Clone(r.buf.Bytes())
}

func startTPMBusRecorder(t *testing.T) *tpmBusRecorder {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	rec := &tpmBusRecorder{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			up, err := net.Dial("tcp", "127.0.0.1:2321")
			if err != nil {
				_ = c.Close()
				continue
			}
			go func() { _, _ = io.Copy(io.MultiWriter(up, rec), c); _ = up.Close() }()
			go func() { _, _ = io.Copy(c, up); _ = c.Close() }()
		}
	}()
	t.Setenv("TPM2_SWTPM_PORT", strconv.Itoa(ln.Addr().(*net.TCPAddr).Port))
	return rec
}

// rc2 item 24 review 2: C_Login and the SO check authorize the sealed object
// with a salted HMAC session, so the PIN never crosses the TPM bus; C_SetPIN
// sends the new PIN only inside the parameter-encrypted TPM2_Create.
func TestSwtpmSealedPINNotOnBus(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	const pin, newPIN = "pin-on-the-bus-7319", "new-pin-on-the-bus-4826"
	path, label, _ := sealedStore(t, pin)
	rec := startTPMBusRecorder(t)
	withSession(t, path, label, func(m *Module, s *Session) {
		if err := s.Login(pin); err != nil {
			t.Fatal(err)
		}
		_ = s.logoutRaw()
		_ = s.Close()
		if so, err := m.ChangePIN(label, pin, newPIN); err != nil || !so {
			t.Fatalf("ChangePIN: %v %v", so, err)
		}
	})
	withSession(t, path, label, func(m *Module, s *Session) {
		if err := s.Login(newPIN); err != nil {
			t.Fatal(err)
		}
	})
	bus := rec.bytes()
	if len(bus) < 1000 {
		t.Fatalf("recorded only %d bytes: the proxy did not see the TPM traffic", len(bus))
	}
	for _, p := range []string{pin, newPIN} {
		if bytes.Contains(bus, []byte(p)) {
			t.Fatalf("the PIN %q crossed the TPM bus in cleartext", p)
		}
	}
	tpmDictionaryLockoutIfTools(t)
}

func tpmDictionaryLockoutIfTools(t *testing.T) {
	if _, err := exec.LookPath("tpm2_dictionarylockout"); err == nil {
		tpmDictionaryLockout(t, "-c")
	}
}
