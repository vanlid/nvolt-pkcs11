//go:build pkcs11 && linux

package pkcs11

// rc2 item 24 F on SoftHSM: CKA_ALWAYS_AUTHENTICATE (context-specific login
// per operation), several tokens with one label, token removed mid-run and a
// module that marks the ECDH output sensitive (the last two injected with
// testCallOverride, since SoftHSM will not do them on demand). The missing
// OAEP-SHA256 fallback (raw RSA + software unpad) is SoftHSM's normal path,
// covered by keyprovider TestPushPullThroughPKCS11Machine.

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"

	nvcrypto "github.com/iluxav/nvolt/internal/crypto"
	"github.com/iluxav/nvolt/internal/hsmtest"
)

func softhsmSession(t *testing.T, mod string) (*Module, *Session) {
	t.Helper()
	m, err := Open(mod)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	s, err := m.OpenSessionRW(hsmtest.TokenLabel)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if err := s.Login(hsmtest.PIN); err != nil {
		t.Fatal(err)
	}
	return m, s
}

// importAlwaysAuthRSA imports an RSA key with CKA_ALWAYS_AUTHENTICATE=true
// (like a PIV 9C key) and returns its handle and public key.
func importAlwaysAuthRSA(t *testing.T, s *Session, id []byte) (Object, *rsa.PublicKey) {
	t.Helper()
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	priv.Precompute()
	tr := []byte{1}
	attrs := []attr{
		{typ: CKA_CLASS, val: encodeCKULong(CKO_PRIVATE_KEY)},
		{typ: CKA_KEY_TYPE, val: encodeCKULong(CKK_RSA)},
		{typ: CKA_TOKEN, val: tr}, {typ: CKA_PRIVATE, val: tr}, {typ: CKA_DECRYPT, val: tr},
		{typ: CKA_SENSITIVE, val: tr}, {typ: CKA_ALWAYS_AUTHENTICATE, val: tr},
		{typ: CKA_ID, val: id},
		{typ: CKA_MODULUS, val: priv.N.Bytes()},
		{typ: CKA_PUBLIC_EXPONENT, val: []byte{1, 0, 1}},
		{typ: CKA_PRIVATE_EXPONENT, val: priv.D.Bytes()},
		{typ: CKA_PRIME_1, val: priv.Primes[0].Bytes()},
		{typ: CKA_PRIME_2, val: priv.Primes[1].Bytes()},
		{typ: CKA_EXPONENT_1, val: priv.Precomputed.Dp.Bytes()},
		{typ: CKA_EXPONENT_2, val: priv.Precomputed.Dq.Bytes()},
		{typ: CKA_COEFFICIENT, val: priv.Precomputed.Qinv.Bytes()},
	}
	tmpl := packTemplate(attrs, s.packed())
	h := newCKULongOut()
	if rv := rvOf(s.m.call(idxCreateObject, s.handle, uintptr(tmpl.ptr()), tmpl.count(), uintptr(h.ptr()))); rv != CKR_OK {
		t.Fatalf("C_CreateObject(always-authenticate RSA): %s", rv)
	}
	return h.get(), &priv.PublicKey
}

func rawDecryptOK(t *testing.T, s *Session, obj Object, pub *rsa.PublicKey) error {
	t.Helper()
	msg := []byte("nvolt-item24-always-authenticate")
	ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := s.DecryptRawRSA(obj, ct)
	if err != nil {
		return err
	}
	got, err := nvcrypto.UnpadOAEPSHA256(raw, (pub.N.BitLen()+7)/8)
	if err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("raw decrypt + unpad: %v", err)
	}
	return nil
}

func TestSoftHSMAlwaysAuthenticate(t *testing.T) {
	mod := hsmtest.Provision(t)
	_, s := softhsmSession(t, mod)
	obj, pub := importAlwaysAuthRSA(t, s, []byte{0x71})

	logins := 0
	testCallHook = func(idx int) {
		if idx == idxLogin {
			logins++
		}
	}
	t.Cleanup(func() { testCallHook = nil })

	// Twice: the context-specific login is per operation.
	for i := 0; i < 2; i++ {
		if err := rawDecryptOK(t, s, obj, pub); err != nil {
			t.Fatalf("decrypt %d with the session PIN: %v", i, err)
		}
	}
	if logins != 2 {
		t.Fatalf("context-specific logins = %d, want 2 (one per operation)", logins)
	}

	// No PIN kept (pin_mode none): refused with a clear error before the
	// operation, never a raw CKR_USER_NOT_LOGGED_IN from the module.
	saved := s.ctxPIN
	s.ctxPIN = nil
	if err := rawDecryptOK(t, s, obj, pub); !errors.Is(err, ErrAlwaysAuthNoPIN) {
		t.Fatalf("no PIN (pin_mode none): got %v, want ErrAlwaysAuthNoPIN", err)
	}

	// A wrong per-use PIN: a clear error, tried once (no retry burning PIN tries).
	s.ctxPIN = []byte("0000")
	logins = 0
	_, err := s.DecryptOAEPSHA256(obj, make([]byte, 256))
	if err == nil {
		t.Fatal("OAEP decrypt with a wrong per-use PIN succeeded")
	}
	// SoftHSM has no OAEP-SHA256: the mechanism error comes before any login.
	if !errors.Is(err, ErrMechanismUnsupported) {
		if !errors.Is(err, ErrContextLogin) || logins != 1 {
			t.Fatalf("wrong per-use PIN: %v after %d logins", err, logins)
		}
	}
	logins = 0
	if err := rawDecryptOK(t, s, obj, pub); !errors.Is(err, ErrContextLogin) || !strings.Contains(err.Error(), "CKR_PIN_INCORRECT") || logins != 1 {
		t.Fatalf("wrong per-use PIN (raw): %v after %d logins", err, logins)
	}
	// The failed operation was ended: the session still works.
	s.ctxPIN = saved
	if err := rawDecryptOK(t, s, obj, pub); err != nil {
		t.Fatalf("decrypt after a failed per-use login: %v", err)
	}
}

func TestSoftHSMDuplicateTokenLabel(t *testing.T) {
	mod := hsmtest.Provision(t)
	cmd := exec.Command("softhsm2-util", "--init-token", "--free", "--label", hsmtest.TokenLabel,
		"--pin", hsmtest.PIN, "--so-pin", hsmtest.SOPIN)
	cmd.Env = os.Environ()
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("second token: %v\n%s", err, out)
	}
	m, err := Open(mod)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	_, err = m.OpenSession(hsmtest.TokenLabel)
	if !errors.Is(err, ErrDuplicateTokenLabel) || !strings.Contains(err.Error(), `2 connected tokens are labelled "nvolt-test"`) {
		t.Fatalf("OpenSession with two same-label tokens: %v", err)
	}
	if _, err := m.EnsureTokenInitialized(hsmtest.TokenLabel, hsmtest.PIN, nil); !errors.Is(err, ErrDuplicateTokenLabel) {
		t.Fatalf("EnsureTokenInitialized: %v", err)
	}
}

func TestSoftHSMTokenRemovedMidRun(t *testing.T) {
	mod := hsmtest.Provision(t)
	_, s := softhsmSession(t, mod)
	priv, err := s.FindRSAPrivateKey([]byte{0x01})
	if err != nil {
		t.Fatal(err)
	}
	pub, err := s.RSAPublicKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	testCallOverride = func(idx int) (uintptr, bool) {
		if idx == idxDecrypt {
			return uintptr(CKR_DEVICE_REMOVED), true
		}
		return 0, false
	}
	t.Cleanup(func() { testCallOverride = nil })
	err = rawDecryptOK(t, s, priv, pub)
	if !errors.Is(err, ErrTokenRemoved) || !IsTokenStateError(err) ||
		!strings.Contains(err.Error(), "CKR_DEVICE_REMOVED") || !strings.Contains(err.Error(), "reconnect it and run the command again") {
		t.Fatalf("decrypt with the token pulled: %v", err)
	}
	testCallOverride = func(idx int) (uintptr, bool) {
		if idx == idxOpenSession {
			return uintptr(CKR_TOKEN_NOT_PRESENT), true
		}
		return 0, false
	}
	if _, err := s.OpenSiblingRW(); err == nil {
		t.Fatal("OpenSiblingRW with the token gone succeeded")
	}
}

func TestSoftHSMECDHSensitiveOutput(t *testing.T) {
	mod := hsmtest.Provision(t)
	_, s := softhsmSession(t, mod)
	c, _ := CurveByKeyType("p256")
	priv, err := s.GenerateECKeyPair("item24-ec", []byte{0x72}, c, false)
	if err != nil {
		t.Fatal(err)
	}
	peer, _ := c.ecdh.GenerateKey(rand.Reader)

	// Sanity: the real module reveals Z.
	if _, err := s.ECDH(priv, c, peer.PublicKey().Bytes()); err != nil {
		t.Fatalf("ECDH: %v", err)
	}

	derived := false
	testCallOverride = func(idx int) (uintptr, bool) {
		switch {
		case idx == idxDeriveKey:
			derived = true
		case idx == idxGetAttributeValue && derived:
			derived = false // the CKA_VALUE read of the derived secret
			return uintptr(CKR_ATTRIBUTE_SENSITIVE), true
		}
		return 0, false
	}
	t.Cleanup(func() { testCallOverride = nil })
	_, err = s.ECDH(priv, c, peer.PublicKey().Bytes())
	if err == nil || !strings.Contains(err.Error(), "libsofthsm2.so derived the shared secret but marked it CKA_SENSITIVE") ||
		!strings.Contains(err.Error(), "derived keys always sensitive") {
		t.Fatalf("sensitive derived secret: %v", err)
	}

	testCallOverride = func(idx int) (uintptr, bool) {
		if idx == idxDeriveKey {
			return uintptr(CKR_TEMPLATE_INCONSISTENT), true
		}
		return 0, false
	}
	_, err = s.ECDH(priv, c, peer.PublicKey().Bytes())
	if err == nil || !strings.Contains(err.Error(), "the module libsofthsm2.so refuses a readable derived secret") {
		t.Fatalf("derive template refused: %v", err)
	}
}
