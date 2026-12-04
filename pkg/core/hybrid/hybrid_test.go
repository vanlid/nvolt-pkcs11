package hybrid

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"strings"
	"testing"
)

var testCtx = Context{MachineID: "m1", Project: "proj", Environment: "prod"}

func mustSeed(t *testing.T) []byte {
	t.Helper()
	s, err := GenerateMLKEMSeed()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

type rsaFixture struct {
	rec Recipient
	ck  ClassicalKey
	pq  PQKey
}

func newRSA(t *testing.T) rsaFixture {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pq, ek, err := NewMLKEMKeyFromSeed(mustSeed(t))
	if err != nil {
		t.Fatal(err)
	}
	return rsaFixture{Recipient{KeyType: "rsa", ClassicalPub: der, PQPub: ek}, NewSoftwareRSAKey(priv), pq}
}

func newP256(t *testing.T) rsaFixture {
	t.Helper()
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(priv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	pq, ek, err := NewMLKEMKeyFromSeed(mustSeed(t))
	if err != nil {
		t.Fatal(err)
	}
	return rsaFixture{Recipient{KeyType: "p256", ClassicalPub: der, PQPub: ek}, NewSoftwareP256Key(priv), pq}
}

func roundtrip(t *testing.T, f rsaFixture) {
	mk := make([]byte, 32)
	rand.Read(mk)
	s, err := Wrap(f.rec, testCtx, mk)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Unwrap(s, testCtx, f.ck, f.pq)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, mk) {
		t.Fatal("master key mismatch")
	}
	if s.PQAlg != "ml-kem-768" {
		t.Fatalf("pq alg %q", s.PQAlg)
	}
}

func TestWrapUnwrapRSA(t *testing.T) {
	f := newRSA(t)
	roundtrip(t, f)
	s, _ := Wrap(f.rec, testCtx, make([]byte, 32))
	if s.ClassicalAlg != "rsa-oaep-sha256" {
		t.Fatalf("alg %q", s.ClassicalAlg)
	}
}

func TestWrapUnwrapP256(t *testing.T) {
	f := newP256(t)
	roundtrip(t, f)
	s, _ := Wrap(f.rec, testCtx, make([]byte, 32))
	if s.ClassicalAlg != "p256-ecdh" {
		t.Fatalf("alg %q", s.ClassicalAlg)
	}
}

func TestUnwrapWrongContext(t *testing.T) {
	for _, f := range []rsaFixture{newRSA(t), newP256(t)} {
		s, err := Wrap(f.rec, testCtx, make([]byte, 32))
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range []Context{
			{"other", testCtx.Project, testCtx.Environment},
			{testCtx.MachineID, "other", testCtx.Environment},
			{testCtx.MachineID, testCtx.Project, "other"},
		} {
			if _, err := Unwrap(s, c, f.ck, f.pq); err == nil {
				t.Fatalf("expected error for ctx %+v", c)
			}
		}
	}
}

func TestUnwrapTampered(t *testing.T) {
	for _, f := range []rsaFixture{newRSA(t), newP256(t)} {
		for name, pick := range map[string]func(*Sealed) []byte{
			"classical": func(s *Sealed) []byte { return s.ClassicalCT },
			"pq":        func(s *Sealed) []byte { return s.PQCT },
			"nonce":     func(s *Sealed) []byte { return s.Nonce },
			"ct":        func(s *Sealed) []byte { return s.Ciphertext },
		} {
			s, err := Wrap(f.rec, testCtx, make([]byte, 32))
			if err != nil {
				t.Fatal(err)
			}
			b := pick(s)
			b[len(b)/2] ^= 1
			if _, err := Unwrap(s, testCtx, f.ck, f.pq); err == nil {
				t.Fatalf("%s/%s: expected error", f.rec.KeyType, name)
			}
		}
	}
}

func TestUnwrapWrongPQKey(t *testing.T) {
	f := newRSA(t)
	s, _ := Wrap(f.rec, testCtx, make([]byte, 32))
	other, _, err := NewMLKEMKeyFromSeed(mustSeed(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Unwrap(s, testCtx, f.ck, other); err == nil {
		t.Fatal("expected error")
	}
}

func TestUnwrapWrongClassicalKey(t *testing.T) {
	for _, mk := range []func(*testing.T) rsaFixture{newRSA, newP256} {
		f, g := mk(t), mk(t)
		s, _ := Wrap(f.rec, testCtx, make([]byte, 32))
		if _, err := Unwrap(s, testCtx, g.ck, f.pq); err == nil {
			t.Fatal("expected error")
		}
	}
}

func TestP256CTIsUncompressedPoint(t *testing.T) {
	f := newP256(t)
	s, _ := Wrap(f.rec, testCtx, make([]byte, 32))
	if len(s.ClassicalCT) != 65 || s.ClassicalCT[0] != 0x04 {
		t.Fatalf("len %d first %x", len(s.ClassicalCT), s.ClassicalCT[0])
	}
}

func TestSeedDeterministic(t *testing.T) {
	seed := mustSeed(t)
	_, a, _ := NewMLKEMKeyFromSeed(seed)
	_, b, _ := NewMLKEMKeyFromSeed(seed)
	if !bytes.Equal(a, b) || len(a) == 0 {
		t.Fatal("not deterministic")
	}
	if _, _, err := NewMLKEMKeyFromSeed(seed[:10]); err == nil {
		t.Fatal("expected short seed error")
	}
}

func TestUnknownAlgAndKeyType(t *testing.T) {
	f := newRSA(t)
	bad := f.rec
	bad.KeyType = "ed25519"
	if _, err := Wrap(bad, testCtx, make([]byte, 32)); err == nil {
		t.Fatal("expected unknown key type error")
	}
	s, _ := Wrap(f.rec, testCtx, make([]byte, 32))
	s.ClassicalAlg = "nope"
	if _, err := Unwrap(s, testCtx, f.ck, f.pq); err == nil {
		t.Fatal("expected alg error")
	}
	s, _ = Wrap(f.rec, testCtx, make([]byte, 32))
	s.PQAlg = ""
	if _, err := Unwrap(s, testCtx, f.ck, f.pq); err == nil {
		t.Fatal("expected pq alg error")
	}
	if _, err := Unwrap(nil, testCtx, f.ck, f.pq); err == nil {
		t.Fatal("expected nil sealed error")
	}
}

func TestFingerprint(t *testing.T) {
	fp := Fingerprint([]byte("abc"))
	if fp != "SHA256:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=" {
		t.Fatal(fp)
	}
}

func TestMasterKeyLength(t *testing.T) {
	f := newRSA(t)
	for _, n := range []int{0, 16, 31, 33, 64} {
		if _, err := Wrap(f.rec, testCtx, make([]byte, n)); err == nil {
			t.Fatalf("master key of %d bytes accepted", n)
		}
	}
}

// shortShareKey returns a classical share of the wrong length.
type shortShareKey struct{ ClassicalKey }

func (k shortShareKey) Recover(ct []byte) ([]byte, error) {
	c, err := k.ClassicalKey.Recover(ct)
	if err != nil {
		return nil, err
	}
	return c[:16], nil
}

func TestUnwrapRejectsShortClassicalShare(t *testing.T) {
	f := newRSA(t)
	s, err := Wrap(f.rec, testCtx, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	_, err = Unwrap(s, testCtx, shortShareKey{f.ck}, f.pq)
	if err == nil || !strings.Contains(err.Error(), "classical share must be 32 bytes") {
		t.Fatalf("want share length error, got %v", err)
	}
}
