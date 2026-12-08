//go:build linux && (pkcs11 || tpm_static)

package pkcs11

// wolfPKCS11 2.1 -> 2.2 behaviour changes, checked against what nvolt does
// (rc2 item 19 A). Same gating and loaders as swtpm_test.go. The pack(1)
// Windows struct change is covered without a TPM by abipack_detect_test.go;
// the stricter C_GenerateKey template check by swtpm_wolf22_purego_test.go
// (it needs a raw template, which the cgo test files cannot build).

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"runtime"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/hsmtest"
)

// swtpmFindOrMakeRSA returns the RSA private key with id on a logged-in RW
// session, generating it on first use, plus a fresh OAEP ciphertext of msg.
func swtpmFindOrMakeRSA(t *testing.T, sess *Session, id, msg []byte) (Object, []byte) {
	t.Helper()
	priv, err := sess.FindRSAPrivateKey(id)
	if err != nil {
		if priv, err = sess.GenerateRSAKeyPair("nvolt-swtpm", id, 2048); err != nil {
			t.Fatalf("GenerateRSAKeyPair: %v", err)
		}
	}
	pub, err := sess.RSAPublicKey(priv)
	if err != nil {
		t.Fatalf("RSAPublicKey: %v", err)
	}
	ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	return priv, ct
}

// TestSwtpmLogoutOnLastSessionClose: 2.2 logs the application out when its
// last session on the token closes. nvolt relies on two things that must keep
// working: (1) a sibling session opened next to a logged-in one can use the
// private key without its own C_Login, and closing that sibling does not log
// the holder out (keyprovider/pkcs11_shared.go keeps one logged-in session per
// process; the sealer opens RW siblings); (2) after every session closed, a new
// session must log in again, and C_Login then works (acquireToken re-logs in
// whenever it reopens).
func TestSwtpmLogoutOnLastSessionClose(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	m, label, pin := swtpmToken(t)
	msg := []byte("nvolt-wolf22-logout-check-32byte")

	holder, err := m.OpenSessionRW(label)
	if err != nil {
		t.Fatal(err)
	}
	if err := holder.Login(pin); err != nil {
		t.Fatalf("Login: %v", err)
	}
	priv, ct := swtpmFindOrMakeRSA(t, holder, []byte{0x51}, msg)

	// (1) sibling without login, then close it: the holder stays logged in.
	sib, err := holder.OpenSiblingRW()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := sib.DecryptOAEPSHA256(priv, ct); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("sibling decrypt without its own login: %v", err)
	}
	if err := sib.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := holder.DecryptOAEPSHA256(priv, ct); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("holder decrypt after the sibling closed: %v", err)
	}

	// (2) close the last session: the next session starts logged out.
	if err := holder.Close(); err != nil {
		t.Fatal(err)
	}
	fresh, err := m.OpenSession(label)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fresh.Close() }()
	if p, err := fresh.FindRSAPrivateKey([]byte{0x51}); err == nil {
		if _, err := fresh.DecryptOAEPSHA256(p, ct); err == nil {
			t.Fatal("private key usable after the last session closed (expected a logout)")
		}
	}
	if err := fresh.Login(pin); err != nil {
		t.Fatalf("Login after the last session closed: %v", err)
	}
	p, err := fresh.FindRSAPrivateKey([]byte{0x51})
	if err != nil {
		t.Fatalf("FindRSAPrivateKey after re-login: %v", err)
	}
	if got, err := fresh.DecryptOAEPSHA256(p, ct); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("decrypt after re-login: %v", err)
	}
}

// TestSwtpmMissingAttribute: 2.2's C_GetAttributeValue returns
// CKR_ATTRIBUTE_TYPE_INVALID for an attribute the object does not have (and
// keeps processing the rest of the template). nvolt asks for one attribute at
// a time and treats any non-OK as "not available", so a missing attribute is
// an error from attributeValue, nothing crashes, and listing still works with
// an AES key (no CKA_MODULUS, no CKA_ID) on the token. Also pins that the
// sealing key template still yields AES-256 (CKA_VALUE_LEN 32) on 2.2: the
// stricter template checks must not push the sealer into its AES-128 fallback.
func TestSwtpmMissingAttribute(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	m, label, pin := swtpmToken(t)
	sess, _, _ := swtpmRSAKey(t, m, label, pin, []byte{0x51})
	key, found, err := sess.FindSecretKey("nvolt-swtpm-aes")
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		if key, err = sess.GenerateAESKey("nvolt-swtpm-aes", 256); err != nil {
			t.Fatalf("GenerateAESKey(256): %v", err)
		}
	}
	vl, err := sess.attributeValue(key, CKA_VALUE_LEN)
	if err != nil {
		t.Fatalf("CKA_VALUE_LEN: %v", err)
	}
	if n := ckULongValue(vl); n != 32 {
		t.Fatalf("sealing key CKA_VALUE_LEN = %d, want 32 (AES-256)", n)
	}
	_, err = sess.attributeValue(key, CKA_MODULUS)
	if err == nil {
		t.Fatal("CKA_MODULUS on an AES key: want an error")
	}
	if !strings.Contains(err.Error(), "CKR_ATTRIBUTE_TYPE_INVALID") {
		t.Fatalf("CKA_MODULUS on an AES key: %v, want CKR_ATTRIBUTE_TYPE_INVALID", err)
	}
	t.Logf("missing attribute: %v", err)

	// List in a module instance of its own, after this one is closed
	// (cleanup's second Close is a no-op): with a second Module open on the
	// same library, the swtpm was left with one transient object loaded.
	_ = sess.Close()
	_ = m.Close()
	toks, err := ListTokensAndKeys(swtpmModulePathFromEnv(t))
	if err != nil {
		t.Fatalf("ListTokensAndKeys with an AES key on the token: %v", err)
	}
	var keys int
	for _, tk := range toks {
		keys += len(tk.Keys)
	}
	if keys == 0 {
		t.Fatal("ListTokensAndKeys: no RSA key listed")
	}
}

// ckULongValue decodes a CK_ULONG attribute value of either width.
func ckULongValue(b []byte) uint64 {
	switch len(b) {
	case 4:
		return uint64(binary.LittleEndian.Uint32(b))
	case 8:
		return binary.LittleEndian.Uint64(b)
	}
	return 0
}

// swtpmModulePathFromEnv is the Open argument for the swtpm module under the
// current loader.
func swtpmModulePathFromEnv(t *testing.T) string {
	t.Helper()
	path, _ := hsmtest.Swtpm(t)
	return swtpmModulePath(path)
}
