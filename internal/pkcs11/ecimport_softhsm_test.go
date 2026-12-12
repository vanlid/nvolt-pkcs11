//go:build pkcs11 && linux

package pkcs11

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"runtime"
	"testing"
	"unsafe"

	"github.com/iluxav/nvolt/internal/hsmtest"
)

const (
	testIdxDeriveKey             = 62 // C_DeriveKey
	testCKMECDH1Derive   uintptr = 0x1050
	testCKDNull          uintptr = 1
	testCKKGenericSecret uintptr = 0x10
)

// testECDH1Params is CK_ECDH1_DERIVE_PARAMS in the natural (unix) layout.
type testECDH1Params struct {
	Kdf       uintptr
	SharedLen uintptr
	Shared    unsafe.Pointer
	PubLen    uintptr
	Pub       unsafe.Pointer
}

// testDeriveECDH runs CKM_ECDH1_DERIVE (CKD_NULL) with the token key priv
// and the peer's uncompressed point, and returns Z (the x-coordinate).
// Test-only; the EC provider owns the real derive.
func testDeriveECDH(t *testing.T, s *Session, priv Object, peer []byte, size int) []byte {
	t.Helper()
	pub := append([]byte(nil), peer...)
	p := &testECDH1Params{Kdf: testCKDNull, PubLen: uintptr(len(pub)), Pub: unsafe.Pointer(&pub[0])}
	mech := &ckMech{m: CK_MECHANISM{Mechanism: testCKMECDH1Derive, Param: unsafe.Pointer(p), ParamLen: unsafe.Sizeof(*p)}}
	f := []byte{0x00}
	tr := []byte{0x01}
	tmpl := packTemplate([]attr{
		{typ: CKA_CLASS, val: encodeCKULong(CKO_SECRET_KEY)},
		{typ: CKA_KEY_TYPE, val: encodeCKULong(testCKKGenericSecret)},
		{typ: CKA_TOKEN, val: f},
		{typ: CKA_SENSITIVE, val: f},
		{typ: CKA_EXTRACTABLE, val: tr},
		{typ: CKA_VALUE_LEN, val: encodeCKULong(uintptr(size))},
	}, false)
	out := newCKULongOut()
	rv := s.m.call(testIdxDeriveKey, s.handle, uintptr(mech.ptr()), priv,
		uintptr(tmpl.ptr()), tmpl.count(), uintptr(out.ptr()))
	runtime.KeepAlive(mech)
	runtime.KeepAlive(p)
	runtime.KeepAlive(pub)
	runtime.KeepAlive(tmpl)
	runtime.KeepAlive(out)
	if code := rvOf(rv); code != CKR_OK {
		t.Fatalf("C_DeriveKey: %s", code)
	}
	z, err := s.getAttribute(out.get(), ckaValue)
	if err != nil {
		t.Fatal(err)
	}
	return z
}

// testFindECPrivateKey finds the EC private key with CKA_ID id.
func testFindECPrivateKey(t *testing.T, s *Session, id []byte) Object {
	t.Helper()
	objs, err := s.findObjects(CKO_PRIVATE_KEY, false, id)
	if err == nil && len(objs) == 1 {
		if kt, kerr := s.getAttribute(objs[0], CKA_KEY_TYPE); kerr != nil || getCKULong(kt) != ckkEC {
			t.Fatalf("key %x is not CKK_EC: %x %v", id, kt, kerr)
		}
	}
	if err != nil || len(objs) != 1 {
		t.Fatalf("find EC key %x: %v (%d objects)", id, err, len(objs))
	}
	return objs[0]
}

// SoftHSM: an imported EC key (P-256/384/521) does ECDH on the token with
// the same result as Go, and its public object carries the right point.
func TestSoftHSMImportECPrivateKeyECDH(t *testing.T) {
	mod := hsmtest.Provision(t)
	m, err := Open(mod)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	s, err := m.OpenSessionRW(hsmtest.TokenLabel)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if err := s.Login(hsmtest.PIN); err != nil {
		t.Fatal(err)
	}
	for i, tc := range []struct {
		curve ecdh.Curve
		size  int
	}{{ecdh.P256(), 32}, {ecdh.P384(), 48}, {ecdh.P521(), 66}} {
		key, _ := tc.curve.GenerateKey(rand.Reader)
		id := []byte{0x40 + byte(i)}
		if _, err := s.ImportECPrivateKey("ec-import", id, key, false); err != nil {
			t.Fatalf("import %d: %v", tc.size, err)
		}
		priv := testFindECPrivateKey(t, s, id)
		// Not a TPM: the imported key is explicitly sensitive and not
		// extractable, and its scalar cannot be read back.
		if v, err := s.getAttribute(priv, CKA_SENSITIVE); err != nil || len(v) != 1 || v[0] != 1 {
			t.Fatalf("P-%d CKA_SENSITIVE %x: %v", tc.size*8, v, err)
		}
		if v, err := s.getAttribute(priv, CKA_EXTRACTABLE); err != nil || len(v) != 1 || v[0] != 0 {
			t.Fatalf("P-%d CKA_EXTRACTABLE %x: %v", tc.size*8, v, err)
		}
		if v, err := s.getAttribute(priv, ckaValue); err == nil && len(v) > 0 {
			t.Fatalf("P-%d: the imported scalar is readable", tc.size*8)
		}
		peer, _ := tc.curve.GenerateKey(rand.Reader)
		want, _ := peer.ECDH(key.PublicKey())
		got := testDeriveECDH(t, s, priv, peer.PublicKey().Bytes(), tc.size)
		if !bytes.Equal(got, want) {
			t.Fatalf("P-%d: token ECDH %x != Go %x", tc.size*8, got, want)
		}
		pubs, err := s.findObjects(CKO_PUBLIC_KEY, false, id)
		if err != nil || len(pubs) != 1 {
			t.Fatalf("public object: %v %d", err, len(pubs))
		}
		pt, err := s.getAttribute(pubs[0], ckaECPoint)
		if err != nil || !bytes.Equal(pt, derOctetString(key.PublicKey().Bytes())) {
			t.Fatalf("CKA_EC_POINT %x: %v", pt, err)
		}
	}
}
