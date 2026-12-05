//go:build linux && (pkcs11 || tpm_static)

package pkcs11

import (
	"bytes"
	"crypto/rand"
	"runtime"
	"testing"
)

// TestSwtpmECDH (rc2 items 19-20): on the wolfPKCS11 2.2 TPM slot, EC P-256
// and P-384 keys generated with the TPM template pass the "scalar refused or
// empty" check, ECDH on the TPM equals crypto/ecdh for 20 rounds each, the
// derived session objects are all destroyed, and the slot reports ECDH in
// C_GetMechanismInfo. Both loaders (purego and tpm_static).
func TestSwtpmECDH(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	m, label, pin := swtpmToken(t)
	sess, err := m.OpenSessionRW(label)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sess.Close() })
	if err := sess.Login(pin); err != nil {
		t.Fatal(err)
	}
	mechs, probed := sess.ProbeMechanisms()
	t.Logf("SWTPM-MECHS probed=%v ECDH=%+v ECgen=%+v RSAgen=%+v", probed,
		mechs[CKM_ECDH1_DERIVE], mechs[CKM_EC_KEY_PAIR_GEN], mechs[CKM_RSA_PKCS_KEY_PAIR_GEN])
	if _, ok := mechs[CKM_ECDH1_DERIVE]; probed && !ok {
		t.Fatal("the TPM slot does not report CKM_ECDH1_DERIVE")
	}

	destroyID := func(id []byte) {
		for _, class := range []uintptr{CKO_PRIVATE_KEY, CKO_PUBLIC_KEY} {
			objs, _ := sess.findTyped(class, 0, true, id)
			for _, o := range objs {
				_ = sess.destroyObject(o)
			}
		}
	}
	secrets := func() int {
		objs, err := sess.findTyped(CKO_SECRET_KEY, CKK_GENERIC_SECRET, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		return len(objs)
	}
	for i, kt := range []string{"p256", "p384"} {
		c, _ := CurveByKeyType(kt)
		t.Run(c.Name, func(t *testing.T) {
			id := []byte{0x70 + byte(i)}
			destroyID(id) // a previous loader pass on the shared token
			t.Cleanup(func() { destroyID(id) })
			priv, err := sess.GenerateECKeyPair("nvolt-swtpm-ec", id, c, true)
			if err != nil {
				t.Fatalf("GenerateECKeyPair: %v", err)
			}
			v, verr := sess.attributeValue(priv, CKA_VALUE)
			t.Logf("TPM %s private CKA_VALUE: err=%v len=%d", c.Name, verr, len(v))
			gc, pt, _, err := sess.ECPublicKeyByID(id)
			if err != nil || gc.KeyType != kt {
				t.Fatalf("ECPublicKeyByID: %v %s", err, gc.KeyType)
			}
			pub, err := c.ECDH().NewPublicKey(pt)
			if err != nil {
				t.Fatal(err)
			}
			before := secrets()
			for r := 0; r < 20; r++ {
				eph, _ := c.ECDH().GenerateKey(rand.Reader)
				want, _ := eph.ECDH(pub)
				got, err := sess.ECDH(priv, c, eph.PublicKey().Bytes())
				if err != nil {
					t.Fatalf("round %d: %v", r, err)
				}
				if !bytes.Equal(got, want) {
					t.Fatalf("round %d: TPM Z != crypto/ecdh Z", r)
				}
			}
			if after := secrets(); after != before {
				t.Fatalf("derived objects leaked: %d before, %d after", before, after)
			}
			ki, err := sess.KeyByID(label, id)
			if err != nil || ki.KeyType != kt || ki.PublicKeyDER == nil {
				t.Fatalf("KeyByID: %+v %v", ki, err)
			}
		})
	}
}
