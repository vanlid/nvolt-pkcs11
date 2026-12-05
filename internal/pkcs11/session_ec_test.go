//go:build pkcs11

package pkcs11

import (
	"bytes"
	"crypto/rand"
	"encoding/asn1"
	"errors"
	"runtime"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/keytype"
)

// SoftHSM integration tests of the EC key provider primitives (rc2 items
// 19-20). They run in scripts/softhsm-test.sh (NVOLT_TEST_PKCS11_MODULE).

func openECTestSession(t *testing.T) *Session {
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

func TestECKeygenECDHMatchesSoftware(t *testing.T) {
	sess := openECTestSession(t)
	for i, c := range Curves {
		t.Run(c.Name, func(t *testing.T) {
			id := []byte{0x40 + byte(i)}
			priv, err := sess.GenerateECKeyPair("ec-"+c.KeyType, id, c, false)
			if err != nil {
				t.Fatalf("GenerateECKeyPair: %v", err)
			}
			if err := sess.CheckECKeyProtected(priv); err != nil {
				t.Fatalf("sensitive SoftHSM key reported exposed: %v", err)
			}
			gc, pt, der, err := sess.ECPublicKeyByID(id)
			if err != nil {
				t.Fatalf("ECPublicKeyByID: %v", err)
			}
			if gc.KeyType != c.KeyType {
				t.Fatalf("curve %s, want %s", gc.KeyType, c.KeyType)
			}
			if kt, _, ok, reason := keytype.Classify(der); kt != c.KeyType || !ok {
				t.Fatalf("Classify: %s %v %s", kt, ok, reason)
			}
			pub, err := c.ECDH().NewPublicKey(pt)
			if err != nil {
				t.Fatal(err)
			}
			for round := 0; round < 3; round++ {
				eph, err := c.ECDH().GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				want, err := eph.ECDH(pub)
				if err != nil {
					t.Fatal(err)
				}
				got, err := sess.ECDH(priv, c, eph.PublicKey().Bytes())
				if err != nil {
					t.Fatalf("token ECDH: %v", err)
				}
				if !bytes.Equal(got, want) || len(got) != c.Size {
					t.Fatalf("token Z %x != software Z %x", got, want)
				}
			}
			ki, err := sess.KeyByID("nvolt-test", id)
			if err != nil {
				t.Fatal(err)
			}
			if ki.KeyType != c.KeyType || ki.Bits != c.Bits || !bytes.Equal(ki.PublicKeyDER, der) || ki.Fingerprint == "" {
				t.Fatalf("KeyByID: %+v", ki)
			}
		})
	}
}

func TestECDHRefusesBadPeerPoint(t *testing.T) {
	sess := openECTestSession(t)
	c, _ := CurveByKeyType("p256")
	priv, err := sess.GenerateECKeyPair("ec-bad-peer", []byte{0x48}, c, false)
	if err != nil {
		t.Fatal(err)
	}
	p384, _ := CurveByKeyType("p384")
	other, _ := p384.ECDH().GenerateKey(rand.Reader)
	for name, peer := range map[string][]byte{
		"other curve": other.PublicKey().Bytes(),
		"garbage":     bytes.Repeat([]byte{0x04}, 65),
		"empty":       nil,
	} {
		if _, err := sess.ECDH(priv, c, peer); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

// TestECDHNoObjectLeak: 50 derives must leave no derived session object
// behind (the item 17 probe leaked one per round and failed after 8).
func TestECDHNoObjectLeak(t *testing.T) {
	sess := openECTestSession(t)
	c, _ := CurveByKeyType("p256")
	priv, err := sess.GenerateECKeyPair("ec-leak", []byte{0x49}, c, false)
	if err != nil {
		t.Fatal(err)
	}
	secrets := func() int {
		objs, err := sess.findTyped(CKO_SECRET_KEY, 0, true, nil)
		if err != nil {
			t.Fatal(err)
		}
		return len(objs)
	}
	before := secrets()
	for i := 0; i < 50; i++ {
		eph, _ := c.ECDH().GenerateKey(rand.Reader)
		if _, err := sess.ECDH(priv, c, eph.PublicKey().Bytes()); err != nil {
			t.Fatalf("round %d: %v", i, err)
		}
	}
	if after := secrets(); after != before {
		t.Fatalf("secret objects before %d, after 50 ECDH rounds %d", before, after)
	}
}

// TestGenerateECKeyPairRefusesExposedScalar: the TPM template
// (SENSITIVE=0, EXTRACTABLE=1) on a software token yields a readable scalar;
// GenerateECKeyPair must refuse it and destroy both halves.
func TestGenerateECKeyPairRefusesExposedScalar(t *testing.T) {
	sess := openECTestSession(t)
	c, _ := CurveByKeyType("p256")
	id := []byte{0x4a}
	_, err := sess.GenerateECKeyPair("ec-exposed", id, c, true)
	if !errors.Is(err, ErrECScalarExposed) {
		t.Fatalf("want ErrECScalarExposed, got %v", err)
	}
	for _, class := range []uintptr{CKO_PRIVATE_KEY, CKO_PUBLIC_KEY} {
		objs, err := sess.findTyped(class, 0, true, id)
		if err != nil {
			t.Fatal(err)
		}
		if len(objs) != 0 {
			t.Fatalf("class %d: %d objects left behind", class, len(objs))
		}
	}
}

// createObject is a test-only C_CreateObject.
func (s *Session) createObject(t *testing.T, attrs []attr) Object {
	t.Helper()
	tmpl := packTemplate(attrs, s.packed())
	h := newCKULongOut()
	rv := s.m.call(idxCreateObject, s.handle, uintptr(tmpl.ptr()), tmpl.count(), uintptr(h.ptr()))
	runtime.KeepAlive(tmpl)
	runtime.KeepAlive(h)
	if code := rvOf(rv); code != CKR_OK {
		t.Fatalf("C_CreateObject: %s", code)
	}
	return h.get()
}

// TestECPointRawAndDER: public-key objects whose CKA_EC_POINT is the spec
// DER OCTET STRING or the bare point both read back as the same key.
func TestECPointRawAndDER(t *testing.T) {
	sess := openECTestSession(t)
	c, _ := CurveByKeyType("p384")
	k, _ := c.ECDH().GenerateKey(rand.Reader)
	raw := k.PublicKey().Bytes()
	der, _ := asn1.Marshal(raw)
	for i, v := range [][]byte{raw, der} {
		id := []byte{0x50 + byte(i)}
		sess.createObject(t, []attr{
			{typ: CKA_CLASS, val: encodeCKULong(CKO_PUBLIC_KEY)},
			{typ: CKA_KEY_TYPE, val: encodeCKULong(CKK_EC)},
			boolAttr(CKA_TOKEN, false),
			{typ: CKA_EC_PARAMS, val: c.ECParams()},
			{typ: CKA_EC_POINT, val: v},
			{typ: CKA_ID, val: id},
		})
		gc, pt, _, err := sess.ECPublicKeyByID(id)
		if err != nil || gc.KeyType != "p384" || !bytes.Equal(pt, raw) {
			t.Fatalf("variant %d: %v %x", i, err, pt)
		}
	}
}

// TestListKeysClassifiesTypes: discovery lists RSA and EC keys with their
// types; an Ed25519 key (CKK_EC_EDWARDS) is listed and classified, never
// mistaken for a usable key.
func TestListKeysClassifiesTypes(t *testing.T) {
	sess := openECTestSession(t)
	c, _ := CurveByKeyType("p256")
	if _, err := sess.GenerateECKeyPair("ec-list", []byte{0x4b}, c, false); err != nil {
		t.Fatal(err)
	}
	edParams, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 3, 101, 112})
	sess.createObject(t, []attr{
		{typ: CKA_CLASS, val: encodeCKULong(CKO_PUBLIC_KEY)},
		{typ: CKA_KEY_TYPE, val: encodeCKULong(CKK_EC_EDWARDS)},
		boolAttr(CKA_TOKEN, false),
		{typ: CKA_EC_PARAMS, val: edParams},
		{typ: CKA_EC_POINT, val: append([]byte{0x04, 0x20}, bytes.Repeat([]byte{7}, 32)...)},
		{typ: CKA_ID, val: []byte{0x4c}},
	})
	types := map[string]string{}
	for _, k := range sess.listKeysOnToken("nvolt-test", true) {
		types[string(k.ID)] = k.KeyType
	}
	if types["\x01"] != "rsa" || types["\x4b"] != "p256" || types["\x4c"] != "ed25519" {
		t.Fatalf("types: %q", types)
	}
	if has, err := sess.HasKeys(); err != nil || !has {
		t.Fatalf("HasKeys: %v %v", has, err)
	}
}

func TestMechanismInfoECDH(t *testing.T) {
	sess := openECTestSession(t)
	mi, err := sess.MechanismInfo(CKM_ECDH1_DERIVE)
	if err != nil {
		t.Fatalf("MechanismInfo: %v", err)
	}
	if mi.Flags&CKF_DERIVE == 0 || mi.MaxKeySize < 384 {
		t.Fatalf("ECDH info %+v", mi)
	}
	if _, err := sess.MechanismInfo(0x7ffffff0); !errors.Is(err, ErrMechanismUnsupported) {
		t.Fatalf("bogus mechanism: %v", err)
	}
}
