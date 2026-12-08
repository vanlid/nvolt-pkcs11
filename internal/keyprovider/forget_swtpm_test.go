//go:build linux && (pkcs11 || tpm_static)

package keyprovider

import (
	"runtime"
	"testing"

	"github.com/iluxav/nvolt/internal/pkcs11"
	"github.com/iluxav/nvolt/pkg/core/seal"
)

// TestForgetTokenObjectsSwtpm (rc2 item 26): on the swtpm-backed wolfPKCS11
// TPM token, machine forget destroys a TPM-generated EC P-256 key pair, an
// RSA-2048 key pair and the machine's seal keys (current and .old), checked
// afterwards from a fresh module instance; other objects stay.
func TestForgetTokenObjectsSwtpm(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	ss := swtpmSealSrc(t)
	ecID, rsaID, keepID := []byte{0x7a}, []byte{0x7b}, []byte{0x7c}

	// withRW runs fn on a logged-in RW session of a fresh module instance.
	withRW := func(fn func(sess *pkcs11.Session)) {
		t.Helper()
		m, err := pkcs11.Open(ss.mod)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = m.Close() }()
		sess, err := m.OpenSessionRW(ss.token)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = sess.Close() }()
		pin, err := resolvePIN("env")
		if err != nil {
			t.Fatal(err)
		}
		if err := sess.Login(pin); err != nil {
			t.Fatal(err)
		}
		fn(sess)
	}
	var ecSPKI, rsaSPKI []byte
	withRW(func(sess *pkcs11.Session) {
		for _, id := range [][]byte{ecID, rsaID, keepID} { // a previous loader pass on the shared token
			_, _ = sess.DestroyKeyObjectsByID(id)
		}
		c, _ := pkcs11.CurveByKeyType("p256")
		if _, err := sess.GenerateECKeyPair("nvolt-forget-ec", ecID, c, true); err != nil {
			t.Fatalf("GenerateECKeyPair: %v", err)
		}
		if _, err := sess.GenerateRSAKeyPair("nvolt-forget-rsa", rsaID, 2048); err != nil {
			t.Fatalf("GenerateRSAKeyPair: %v", err)
		}
		if _, err := sess.GenerateECKeyPair("nvolt-forget-keep", keepID, c, true); err != nil {
			t.Fatalf("GenerateECKeyPair (keep): %v", err)
		}
		var err error
		if ecSPKI, err = tokenKeySPKI(sess, ss.token, ecID); err != nil || len(ecSPKI) == 0 {
			t.Fatalf("EC spki: %v", err)
		}
		if rsaSPKI, err = tokenKeySPKI(sess, ss.token, rsaID); err != nil || len(rsaSPKI) == 0 {
			t.Fatalf("RSA spki: %v", err)
		}
	})
	t.Cleanup(func() {
		withRW(func(sess *pkcs11.Session) { _, _ = sess.DestroyKeyObjectsByID(keepID) })
	})

	src := ss.keySource()
	const id = "m-forget-swtpm"
	cur, old := SealKeyLabels(id)
	withSwtpmSealer(t, src, id, func(s seal.Sealer) {
		if _, err := seal.SealSeed(s, pkcs11TestSeed); err != nil {
			t.Fatal(err)
		}
	})
	if err := BeginTPMSealKeyRotation(src, id); err != nil {
		t.Fatal(err)
	}
	withSwtpmSealer(t, src, id, func(s seal.Sealer) {
		if _, err := seal.SealSeed(s, pkcs11TestSeed); err != nil {
			t.Fatal(err)
		}
	})

	res, err := ForgetTokenObjects(TokenForget{Src: *src, KeyID: ecID, KeySPKI: ecSPKI, SealLabels: []string{cur, old}})
	if err != nil || res.KeyObjects < 1 || len(res.SealKeys) != 2 {
		t.Fatalf("EC + seal keys: %+v, %v", res, err)
	}
	res, err = ForgetTokenObjects(TokenForget{Src: *src, KeyID: rsaID, KeySPKI: rsaSPKI})
	if err != nil || res.KeyObjects < 1 {
		t.Fatalf("RSA: %+v, %v", res, err)
	}

	withRW(func(sess *pkcs11.Session) {
		for _, id := range [][]byte{ecID, rsaID} {
			if n, err := sess.CountKeyObjectsByID(id); err != nil || n != 0 {
				t.Fatalf("id %x: %d object(s) left (%v)", id, n, err)
			}
		}
		if n, err := sess.CountKeyObjectsByID(keepID); err != nil || n == 0 {
			t.Fatalf("the other key pair was touched: %d, %v", n, err)
		}
		for _, l := range []string{cur, old} {
			if _, found, err := sess.FindSecretKey(l); err != nil || found {
				t.Fatalf("seal key %q still there (%v)", l, err)
			}
		}
	})
}
