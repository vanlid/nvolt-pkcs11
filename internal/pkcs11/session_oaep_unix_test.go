//go:build pkcs11 && !windows

package pkcs11

// Split out of session_test.go (rc2 item 27 A): it builds the LP64
// CK_MECHANISM / ckOAEPParams structs by hand (abi_unix.go), which do not
// exist on Windows, so the -tags pkcs11 test package now compiles there too.

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"testing"
	"unsafe"
)

// TestNativeOAEPDecryptPathSHA1 proves the full on-token decrypt FFI path
// (C_DecryptInit + the two-call C_Decrypt length pattern) works end-to-end,
// independent of which OAEP hash the token supports. It uses SHA-1 solely
// because that is the only OAEP hash SoftHSM 2.6.1 accepts; SHA-1 is NOT the
// product wrap format (SHA-256 is). This test is the spike's definitive PASS:
// a wrong CK_FUNCTION_LIST index or header offset would fail it immediately.
func TestNativeOAEPDecryptPathSHA1(t *testing.T) {
	m, err := Open(testModulePath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	sess, err := m.OpenSession("nvolt-test")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sess.Close() }()
	if err := sess.Login("1234"); err != nil {
		t.Fatal(err)
	}
	priv, err := sess.FindRSAPrivateKey([]byte{0x01})
	if err != nil {
		t.Fatal(err)
	}
	pub, err := sess.RSAPublicKey(priv)
	if err != nil {
		t.Fatal(err)
	}

	msg := []byte("nvolt-master-key-32-bytes-xxxxxx")
	ct, err := rsa.EncryptOAEP(sha1.New(), rand.Reader, pub, msg, nil)
	if err != nil {
		t.Fatal(err)
	}

	const (
		ckmSHA1     uintptr = 0x00000220 // CKM_SHA_1
		ckgMGF1SHA1 uintptr = 0x00000001 // CKG_MGF1_SHA1
	)
	params := ckOAEPParams{HashAlg: ckmSHA1, Mgf: ckgMGF1SHA1, SourceType: CKZ_DATA_SPECIFIED}
	mech := CK_MECHANISM{Mechanism: CKM_RSA_PKCS_OAEP, Param: unsafe.Pointer(&params), ParamLen: unsafe.Sizeof(params)}
	rv := sess.m.call(idxDecryptInit, sess.handle, uintptr(unsafe.Pointer(&mech)), priv)
	if CKRV(rv) != CKR_OK {
		t.Fatalf("C_DecryptInit(OAEP-SHA1): %s", CKRV(rv))
	}
	got, err := sess.doDecrypt(ct)
	if err != nil {
		t.Fatalf("on-token C_Decrypt: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("SHA-1 round-trip mismatch: got %q want %q", got, msg)
	}
}
