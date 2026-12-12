package hybrid

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"strings"
	"testing"
)

func TestClassicalAllECSchemes(t *testing.T) {
	ctSize := map[string]int{"p256": 65, "p384": 97, "p521": 133, "x25519": 32}
	fx := map[string]rsaFixture{}
	for kt := range ctSize {
		fx[kt] = newEC(t, kt)
	}
	for kt, f := range fx {
		t.Run(kt, func(t *testing.T) {
			mk := make([]byte, 32)
			rand.Read(mk)
			s, err := WrapClassical(f.rec, testCtx, mk)
			if err != nil {
				t.Fatal(err)
			}
			if s.PQAlg != "" || s.PQCT != nil || len(s.ClassicalCT) != ctSize[kt] || s.ClassicalAlg != schemes[kt].alg {
				t.Fatalf("sealed %+v", s)
			}
			got, err := UnwrapClassical(s, testCtx, f.ck)
			if err != nil || !bytes.Equal(got, mk) {
				t.Fatalf("round trip: %v", err)
			}
			// works without the recipient's pq key at all
			noPQ := f.rec
			noPQ.PQPub = nil
			if _, err := WrapClassical(noPQ, testCtx, mk); err != nil {
				t.Fatalf("no pq pub: %v", err)
			}
			// context binding
			for _, cx := range []Context{{"o", testCtx.Project, testCtx.Environment}, {testCtx.MachineID, "o", testCtx.Environment}, {testCtx.MachineID, testCtx.Project, "o"}} {
				if _, err := UnwrapClassical(s, cx, f.ck); err == nil {
					t.Fatalf("ctx %+v accepted", cx)
				}
			}
			// tamper
			for i := 0; i < 3; i++ {
				s2, _ := WrapClassical(f.rec, testCtx, mk)
				b := [][]byte{s2.ClassicalCT, s2.Nonce, s2.Ciphertext}[i]
				b[len(b)/2] ^= 1
				if _, err := UnwrapClassical(s2, testCtx, f.ck); err == nil {
					t.Fatalf("tampered field %d accepted", i)
				}
			}
			// wrong key of the same type
			if _, err := UnwrapClassical(s, testCtx, newEC(t, kt).ck); err == nil {
				t.Fatal("wrong key accepted")
			}
			// manual derivation: ikm = c only, info = classical label
			c, _ := f.ck.Recover(s.ClassicalCT)
			var info []byte
			info = append(info, "nvolt/wrap/classical-v1"...)
			for _, fld := range [][]byte{[]byte("m1"), []byte("proj"), []byte("prod"), s.ClassicalCT} {
				info = append(info, byte(len(fld)>>8), byte(len(fld)))
				info = append(info, fld...)
			}
			kek, _ := hkdf.Key(sha256.New, c, nil, string(info), 32)
			blk, _ := aes.NewCipher(kek)
			gcm, _ := cipher.NewGCM(blk)
			if pt, err := gcm.Open(nil, s.Nonce, s.Ciphertext, info); err != nil || !bytes.Equal(pt, mk) {
				t.Fatalf("manual classical-v1 derivation: %v", err)
			}
		})
	}
	// cross-scheme: every EC key refuses every other EC scheme's wrap
	for an, a := range fx {
		s, _ := WrapClassical(a.rec, testCtx, make([]byte, 32))
		for bn, b := range fx {
			if an == bn {
				continue
			}
			if _, err := UnwrapClassical(s, testCtx, b.ck); err == nil || !strings.Contains(err.Error(), "does not match key type") {
				t.Fatalf("%s wrap / %s key: %v", an, bn, err)
			}
		}
	}
}

func TestClassicalVersusHybrid(t *testing.T) {
	f := newEC(t, "p256")
	h, _ := Wrap(f.rec, testCtx, make([]byte, 32))
	if _, err := UnwrapClassical(h, testCtx, f.ck); err == nil || !strings.Contains(err.Error(), "has a pq part") {
		t.Fatalf("hybrid as classical: %v", err)
	}
	c, _ := WrapClassical(f.rec, testCtx, make([]byte, 32))
	if _, err := Unwrap(c, testCtx, f.ck, f.pq); err == nil || !strings.Contains(err.Error(), "no pq part") {
		t.Fatalf("classical as hybrid: %v", err)
	}
	// stripping the pq part of a hybrid wrap does not give a classical wrap
	h.PQAlg, h.PQCT = "", nil
	if _, err := UnwrapClassical(h, testCtx, f.ck); err == nil || !strings.Contains(err.Error(), "authentication failed") {
		t.Fatalf("stripped hybrid: %v", err)
	}
}

func TestClassicalRefusesRSA(t *testing.T) {
	f := newRSABits(t, 2048)
	if _, err := WrapClassical(f.rec, testCtx, make([]byte, 32)); err == nil || !strings.Contains(err.Error(), "v1 wrap") {
		t.Fatalf("rsa classical: %v", err)
	}
	s := &Sealed{ClassicalAlg: AlgRSA, ClassicalCT: make([]byte, 256), Nonce: make([]byte, 12), Ciphertext: make([]byte, 48)}
	if _, err := UnwrapClassical(s, testCtx, f.ck); err == nil || !strings.Contains(err.Error(), "v1 wrap") {
		t.Fatalf("rsa classical unwrap: %v", err)
	}
	bad := f.rec
	bad.KeyType = "ed25519"
	if _, err := WrapClassical(bad, testCtx, make([]byte, 32)); err == nil {
		t.Fatal("unknown key type accepted")
	}
	if _, err := WrapClassical(newEC(t, "x25519").rec, testCtx, make([]byte, 16)); err == nil {
		t.Fatal("short master key accepted")
	}
}
