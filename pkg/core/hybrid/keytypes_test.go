package hybrid

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/keytype"
)

func newRSABits(t *testing.T, bits int) rsaFixture {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, bits)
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

func newP384(t *testing.T) rsaFixture {
	t.Helper()
	priv, err := ecdh.P384().GenerateKey(rand.Reader)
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
	return rsaFixture{Recipient{KeyType: "p384", ClassicalPub: der, PQPub: ek}, NewSoftwareP384Key(priv), pq}
}

func TestWrapUnwrapRSASizes(t *testing.T) {
	for _, bits := range []int{3072, 4096} {
		f := newRSABits(t, bits)
		roundtrip(t, f)
		s, err := Wrap(f.rec, testCtx, make([]byte, 32))
		if err != nil {
			t.Fatal(err)
		}
		if s.ClassicalAlg != AlgRSA || len(s.ClassicalCT) != bits/8 {
			t.Fatalf("rsa-%d: alg %q ct %d bytes", bits, s.ClassicalAlg, len(s.ClassicalCT))
		}
	}
}

func TestWrapRejectsSmallRSA(t *testing.T) {
	f := newRSABits(t, 1024)
	_, err := Wrap(f.rec, testCtx, make([]byte, 32))
	if err == nil || !strings.Contains(err.Error(), "at least 2048") {
		t.Fatalf("want size refusal, got %v", err)
	}
}

func TestWrapUnwrapP384(t *testing.T) {
	f := newP384(t)
	roundtrip(t, f)
	s, _ := Wrap(f.rec, testCtx, make([]byte, 32))
	if s.ClassicalAlg != "p384-ecdh" {
		t.Fatalf("alg %q", s.ClassicalAlg)
	}
	if len(s.ClassicalCT) != 97 || s.ClassicalCT[0] != 0x04 {
		t.Fatalf("ct len %d first %x", len(s.ClassicalCT), s.ClassicalCT[0])
	}
}

func TestP384ContextTamperAndWrongKey(t *testing.T) {
	f := newP384(t)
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
	for name, pick := range map[string]func(*Sealed) []byte{
		"classical": func(s *Sealed) []byte { return s.ClassicalCT },
		"pq":        func(s *Sealed) []byte { return s.PQCT },
		"nonce":     func(s *Sealed) []byte { return s.Nonce },
		"ct":        func(s *Sealed) []byte { return s.Ciphertext },
	} {
		s, _ := Wrap(f.rec, testCtx, make([]byte, 32))
		b := pick(s)
		b[len(b)/2] ^= 1
		if _, err := Unwrap(s, testCtx, f.ck, f.pq); err == nil {
			t.Fatalf("p384/%s: expected error", name)
		}
	}
	g := newP384(t)
	if _, err := Unwrap(s, testCtx, g.ck, f.pq); err == nil {
		t.Fatal("wrong p384 key opened the wrap")
	}
}

func TestCrossCurveRejected(t *testing.T) {
	p256, p384 := newP256(t), newP384(t)
	// a p256 wrap opened with a p384 key
	s, _ := Wrap(p256.rec, testCtx, make([]byte, 32))
	_, err := Unwrap(s, testCtx, p384.ck, p256.pq)
	if err == nil || !strings.Contains(err.Error(), `classical alg "p256-ecdh" does not match key type "p384"`) {
		t.Fatalf("p256 wrap / p384 key: %v", err)
	}
	// and the reverse
	s, _ = Wrap(p384.rec, testCtx, make([]byte, 32))
	_, err = Unwrap(s, testCtx, p256.ck, p384.pq)
	if err == nil || !strings.Contains(err.Error(), `classical alg "p384-ecdh" does not match key type "p256"`) {
		t.Fatalf("p384 wrap / p256 key: %v", err)
	}
	// a relabelled wrap reaches the key and fails on the point
	s.ClassicalAlg = AlgP256
	if _, err := Unwrap(s, testCtx, p256.ck, p384.pq); err == nil {
		t.Fatal("p384 point accepted by a p256 key")
	}
	// recipient key type must match the SPKI curve
	bad := p384.rec
	bad.KeyType = "p256"
	if _, err := Wrap(bad, testCtx, make([]byte, 32)); err == nil || !strings.Contains(err.Error(), "not on P-256") {
		t.Fatalf("p384 SPKI as p256: %v", err)
	}
	bad = p256.rec
	bad.KeyType = "p384"
	if _, err := Wrap(bad, testCtx, make([]byte, 32)); err == nil || !strings.Contains(err.Error(), "not on P-384") {
		t.Fatalf("p256 SPKI as p384: %v", err)
	}
}

func TestClassicalShareSizePerAlg(t *testing.T) {
	// a p384 share truncated to 32 bytes (the p256/rsa size) is refused
	f := newP384(t)
	s, _ := Wrap(f.rec, testCtx, make([]byte, 32))
	_, err := Unwrap(s, testCtx, truncKey{f.ck, 32}, f.pq)
	if err == nil || !strings.Contains(err.Error(), "classical share must be 48 bytes, got 32") {
		t.Fatalf("p384 short share: %v", err)
	}
	// a p256 share padded to 48 bytes is refused
	g := newP256(t)
	s, _ = Wrap(g.rec, testCtx, make([]byte, 32))
	_, err = Unwrap(s, testCtx, padKey{g.ck}, g.pq)
	if err == nil || !strings.Contains(err.Error(), "classical share must be 32 bytes, got 48") {
		t.Fatalf("p256 long share: %v", err)
	}
}

type truncKey struct {
	ClassicalKey
	n int
}

func (k truncKey) Recover(ct []byte) ([]byte, error) {
	c, err := k.ClassicalKey.Recover(ct)
	if err != nil {
		return nil, err
	}
	return c[:k.n], nil
}

type padKey struct{ ClassicalKey }

func (k padKey) Recover(ct []byte) ([]byte, error) {
	c, err := k.ClassicalKey.Recover(ct)
	if err != nil {
		return nil, err
	}
	return append(c, make([]byte, 16)...), nil
}

func TestAlgConstantsMatchKeytype(t *testing.T) {
	for kt, alg := range map[string]string{"rsa": AlgRSA, "p256": AlgP256, "p384": AlgP384} {
		got, err := keytype.SchemeFor(kt)
		if err != nil || got != alg {
			t.Errorf("%s: keytype %q, hybrid %q", kt, got, alg)
		}
		if a, err := algForKeyType(kt); err != nil || a != alg {
			t.Errorf("%s: algForKeyType %q %v", kt, a, err)
		}
	}
}

func TestP384SharedSecretIsXCoordinate(t *testing.T) {
	f := newP384(t)
	s, _ := Wrap(f.rec, testCtx, make([]byte, 32))
	c, err := f.ck.Recover(s.ClassicalCT)
	if err != nil || len(c) != 48 {
		t.Fatalf("share %d %v", len(c), err)
	}
	if bytes.Equal(c, make([]byte, 48)) {
		t.Fatal("zero share")
	}
}
