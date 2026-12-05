//go:build linux && (pkcs11 || tpm_static)

package pkcs11

// rc2 item 24 A: the module is built with wolfPKCS11's PBKDF2 PIN/token-key KDF
// (600000 iterations, salt = token seed; build/pkcs11/build-module.sh fails the
// build unless that reaches HashPIN). These swtpm tests check that a token store
// created with that build works end to end: a PIN token logs in after a module
// reload (store re-read, token key re-derived), a wrong PIN is refused without
// damaging the store. Each test uses its own token store directory on the
// shared swtpm. (An empty-PIN store is not tested: nvolt never initializes the
// TPM token without a PIN, and on an uninitialized wolfPKCS11 token objects are
// not persisted across a reload, with the old scrypt build as with this one;
// see the item 24 ledger.)

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"runtime"
	"strings"
	"testing"
	"time"
)

// swtpmFreshStore points the module at a new, empty token store for this test
// and returns the module path and the token label (from a first listing).
func swtpmFreshStore(t *testing.T) (path, label string) {
	t.Helper()
	path = swtpmModulePathFromEnv(t)
	t.Setenv("WOLFPKCS11_TOKEN_PATH", t.TempDir())
	toks, err := ListTokensAndKeys(path)
	if err != nil || len(toks) == 0 {
		t.Fatalf("ListTokensAndKeys on a fresh store: %v (%d tokens)", err, len(toks))
	}
	return path, toks[0].Label
}

// swtpmOAEPRoundTrip decrypts a fresh OAEP ciphertext with the RSA key id.
func swtpmOAEPRoundTrip(t *testing.T, sess *Session, id []byte) {
	t.Helper()
	priv, err := sess.FindRSAPrivateKey(id)
	if err != nil {
		t.Fatalf("FindRSAPrivateKey after reload: %v", err)
	}
	pub, err := sess.RSAPublicKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("nvolt-item24-pbkdf2-store-check!")
	ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := sess.DecryptOAEPSHA256(priv, ct)
	if err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("decrypt after reload: %v", err)
	}
}

func TestSwtpmPBKDF2PINStore(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	path, label := swtpmFreshStore(t)
	const pin = "item24-pin"
	id := []byte{0x24, 0x0a}

	m, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if inited, err := m.EnsureTokenInitialized(label, pin, nil); err != nil || !inited {
		t.Fatalf("EnsureTokenInitialized: inited=%v err=%v", inited, err)
	}
	sess, err := m.OpenSessionRW(label)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := sess.Login(pin); err != nil {
		t.Fatalf("Login on the new store: %v", err)
	}
	t.Logf("PBKDF2 login took %v", time.Since(start))
	if _, err := sess.GenerateRSAKeyPair("nvolt-item24", id, 2048); err != nil {
		t.Fatal(err)
	}
	_ = sess.Close()
	_ = m.Close()

	// Reload: the store is read back and the token key re-derived from the PIN.
	m, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	sess, err = m.OpenSessionRW(label)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sess.Close() }()
	if err := sess.Login("wrong-pin"); err == nil || !strings.Contains(err.Error(), "CKR_PIN_INCORRECT") {
		t.Fatalf("wrong PIN: got %v, want CKR_PIN_INCORRECT", err)
	}
	if err := sess.Login(pin); err != nil {
		t.Fatalf("Login after reload (and after a wrong PIN): %v", err)
	}
	swtpmOAEPRoundTrip(t, sess, id)
}
