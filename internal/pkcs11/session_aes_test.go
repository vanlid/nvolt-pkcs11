//go:build pkcs11

package pkcs11

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// openAESTestSession provisions the SoftHSM fixture token and returns a
// logged-in read-write session on it (C_GenerateKey with CKA_TOKEN=true needs
// RW).
func openAESTestSession(t *testing.T) *Session {
	t.Helper()
	m, err := Open(testModulePath(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	sess, err := m.OpenSessionRW("nvolt-test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sess.Close() })
	if err := sess.Login("1234"); err != nil {
		t.Fatal(err)
	}
	return sess
}

// TestAESGCMRoundTripSoftHSM: a token AES-256 key encrypts and decrypts with
// CKM_AES_GCM (caller-supplied 96-bit IV, AAD, 128-bit tag); a wrong AAD or a
// flipped ciphertext byte fails to decrypt.
func TestAESGCMRoundTripSoftHSM(t *testing.T) {
	sess := openAESTestSession(t)
	key, err := sess.GenerateAESKey("nvolt-pq-seal-test", 256)
	if err != nil {
		t.Fatalf("GenerateAESKey: %v", err)
	}
	iv := bytes.Repeat([]byte{0x42}, 12)
	aad := []byte("nvolt/seal/tpm|m1")
	pt := bytes.Repeat([]byte{7}, 64)
	ct, err := sess.EncryptAESGCM(key, iv, aad, pt)
	if err != nil {
		t.Fatalf("EncryptAESGCM: %v", err)
	}
	if len(ct) != len(pt)+16 {
		t.Fatalf("ciphertext+tag length = %d, want %d", len(ct), len(pt)+16)
	}
	got, err := sess.DecryptAESGCM(key, iv, aad, ct)
	if err != nil {
		t.Fatalf("DecryptAESGCM: %v", err)
	}
	if !bytes.Equal(got, pt) {
		t.Fatal("round trip mismatch")
	}
	if _, err := sess.DecryptAESGCM(key, iv, []byte("nvolt/seal/tpm|m2"), ct); err == nil {
		t.Fatal("decrypt with wrong AAD succeeded")
	}
	bad := bytes.Clone(ct)
	bad[0] ^= 1
	if _, err := sess.DecryptAESGCM(key, iv, aad, bad); err == nil {
		t.Fatal("decrypt of tampered ciphertext succeeded")
	}
}

// TestFindSecretKeyByLabel: FindSecretKey finds exactly the labeled AES key
// and reports not-found (no error) for an absent label.
func TestFindSecretKeyByLabel(t *testing.T) {
	sess := openAESTestSession(t)
	if _, ok, err := sess.FindSecretKey("nvolt-pq-seal-absent"); err != nil || ok {
		t.Fatalf("absent label: ok=%v err=%v", ok, err)
	}
	if _, err := sess.GenerateAESKey("nvolt-pq-seal-a", 256); err != nil {
		t.Fatal(err)
	}
	if _, err := sess.GenerateAESKey("nvolt-pq-seal-b", 128); err != nil {
		t.Fatal(err)
	}
	a, ok, err := sess.FindSecretKey("nvolt-pq-seal-a")
	if err != nil || !ok {
		t.Fatalf("find a: ok=%v err=%v", ok, err)
	}
	b, ok, err := sess.FindSecretKey("nvolt-pq-seal-b")
	if err != nil || !ok {
		t.Fatalf("find b: ok=%v err=%v", ok, err)
	}
	if a == b {
		t.Fatal("distinct labels resolved to the same object")
	}
}

// TestGenerateAESKeyAttributes: the sealing key is a persistent, private,
// sensitive, non-extractable AES secret key of the requested size, usable
// only for encrypt/decrypt (see the controller ruling on key attributes).
func TestGenerateAESKeyAttributes(t *testing.T) {
	sess := openAESTestSession(t)
	key, err := sess.GenerateAESKey("nvolt-pq-seal-attrs", 256)
	if err != nil {
		t.Fatal(err)
	}
	want := map[uintptr][]byte{
		CKA_CLASS:       encodeCKULong(CKO_SECRET_KEY),
		CKA_KEY_TYPE:    encodeCKULong(CKK_AES),
		CKA_VALUE_LEN:   encodeCKULong(32),
		CKA_TOKEN:       {1},
		CKA_PRIVATE:     {1},
		CKA_SENSITIVE:   {1},
		CKA_EXTRACTABLE: {0},
		CKA_ENCRYPT:     {1},
		CKA_DECRYPT:     {1},
		CKA_LABEL:       []byte("nvolt-pq-seal-attrs"),
	}
	for typ, v := range want {
		got, err := sess.getAttribute(key, typ)
		if err != nil {
			t.Fatalf("attribute %#x: %v", typ, err)
		}
		if !bytes.Equal(got, v) {
			t.Fatalf("attribute %#x = %x, want %x", typ, got, v)
		}
	}
}

// TestOpenSiblingRWSharesLogin: a sibling RW session opened from a logged-in
// read-only session is already authenticated (PKCS#11 login state is per
// token, per application), so it can create private token objects without a
// second C_Login — the basis for Review Focus 4 (no second PIN prompt).
func TestOpenSiblingRWSharesLogin(t *testing.T) {
	m, err := Open(testModulePath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	ro, err := m.OpenSession("nvolt-test")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ro.Close() }()
	if err := ro.Login("1234"); err != nil {
		t.Fatal(err)
	}
	rw, err := ro.OpenSiblingRW()
	if err != nil {
		t.Fatalf("OpenSiblingRW: %v", err)
	}
	if _, err := rw.GenerateAESKey("nvolt-pq-seal-sibling", 256); err != nil {
		t.Fatalf("generate in sibling (no second login): %v", err)
	}
	_ = rw.Close()
	if _, ok, err := ro.FindSecretKey("nvolt-pq-seal-sibling"); err != nil || !ok {
		t.Fatalf("key generated in sibling not visible to original session: ok=%v err=%v", ok, err)
	}
	// A repeated login (the RSA decrypt path already logged in) is not an error.
	if err := ro.Login("1234"); err != nil {
		t.Fatalf("second Login on an authenticated token: %v", err)
	}
}

// TestVerifySealingKeyAES: a key made by GenerateAESKey passes
// VerifySealingKey; a key planted under a sealing label that is extractable
// and not sensitive is refused with ErrWeakSecretKey.
func TestVerifySealingKeyAES(t *testing.T) {
	sess := openAESTestSession(t)
	good, err := sess.GenerateAESKey("nvolt-pq-seal-strong", 256)
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.VerifySealingKey(good); err != nil {
		t.Fatalf("VerifySealingKey(GenerateAESKey key): %v", err)
	}
	weak := aesKeyAttrs("nvolt-pq-seal-weak", 256)
	for i := range weak {
		switch weak[i].typ {
		case CKA_SENSITIVE:
			weak[i].val = []byte{0}
		case CKA_EXTRACTABLE:
			weak[i].val = []byte{1}
		}
	}
	if _, err := sess.generateSecretKey(weak, 256); err != nil {
		t.Fatalf("plant weak key: %v", err)
	}
	key, ok, err := sess.FindSecretKey("nvolt-pq-seal-weak")
	if err != nil || !ok {
		t.Fatalf("find weak key: ok=%v err=%v", ok, err)
	}
	err = sess.VerifySealingKey(key)
	if !errors.Is(err, ErrWeakSecretKey) {
		t.Fatalf("VerifySealingKey(weak) = %v, want ErrWeakSecretKey", err)
	}
	for _, want := range []string{"CKA_SENSITIVE", "CKA_EXTRACTABLE"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q", err, want)
		}
	}
}
