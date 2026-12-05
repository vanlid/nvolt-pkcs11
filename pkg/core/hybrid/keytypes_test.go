package hybrid

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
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
	for kt, alg := range map[string]string{"rsa": AlgRSA, "p256": AlgP256, "p384": AlgP384, "p521": AlgP521, "x25519": AlgX25519} {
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

func newEC(t *testing.T, kt string) rsaFixture {
	t.Helper()
	curve := schemes[kt].curve
	priv, err := curve.GenerateKey(rand.Reader)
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
	ck := map[string]func(*ecdh.PrivateKey) ClassicalKey{
		"p256": NewSoftwareP256Key, "p384": NewSoftwareP384Key, "p521": NewSoftwareP521Key, "x25519": NewSoftwareX25519Key,
	}[kt](priv)
	return rsaFixture{Recipient{KeyType: kt, ClassicalPub: der, PQPub: ek}, ck, pq}
}

// allSchemes covers every classical scheme of hybrid-v1.
func allSchemes(t *testing.T) map[string]rsaFixture {
	return map[string]rsaFixture{
		"rsa2048": newRSABits(t, 2048), "rsa3072": newRSABits(t, 3072), "rsa4096": newRSABits(t, 4096),
		"p256": newEC(t, "p256"), "p384": newEC(t, "p384"), "p521": newEC(t, "p521"), "x25519": newEC(t, "x25519"),
	}
}

func TestAllSchemes(t *testing.T) {
	ctSize := map[string]int{"rsa2048": 256, "rsa3072": 384, "rsa4096": 512, "p256": 65, "p384": 97, "p521": 133, "x25519": 32}
	shareSize := map[string]int{"rsa2048": 32, "rsa3072": 32, "rsa4096": 32, "p256": 32, "p384": 48, "p521": 66, "x25519": 32}
	alg := map[string]string{"rsa2048": AlgRSA, "rsa3072": AlgRSA, "rsa4096": AlgRSA, "p256": AlgP256, "p384": AlgP384, "p521": "p521-ecdh", "x25519": "x25519"}
	fx := allSchemes(t)
	for name, f := range fx {
		t.Run(name, func(t *testing.T) {
			roundtrip(t, f)
			s, err := Wrap(f.rec, testCtx, make([]byte, 32))
			if err != nil {
				t.Fatal(err)
			}
			if s.ClassicalAlg != alg[name] || len(s.ClassicalCT) != ctSize[name] {
				t.Fatalf("alg %q ct %d", s.ClassicalAlg, len(s.ClassicalCT))
			}
			c, err := f.ck.Recover(s.ClassicalCT)
			if err != nil || len(c) != shareSize[name] {
				t.Fatalf("share %d %v", len(c), err)
			}
			// wrong context
			for _, cx := range []Context{{"o", testCtx.Project, testCtx.Environment}, {testCtx.MachineID, "o", testCtx.Environment}, {testCtx.MachineID, testCtx.Project, "o"}} {
				if _, err := Unwrap(s, cx, f.ck, f.pq); err == nil {
					t.Fatalf("ctx %+v accepted", cx)
				}
			}
			// tamper each field
			for i := 0; i < 4; i++ {
				s2, _ := Wrap(f.rec, testCtx, make([]byte, 32))
				b := [][]byte{s2.ClassicalCT, s2.PQCT, s2.Nonce, s2.Ciphertext}[i]
				b[len(b)/2] ^= 1
				if _, err := Unwrap(s2, testCtx, f.ck, f.pq); err == nil {
					t.Fatalf("tampered field %d accepted", i)
				}
			}
			// wrong key of the same type
			var g rsaFixture
			if f.rec.KeyType == "rsa" {
				g = newRSABits(t, 2048)
			} else {
				g = newEC(t, f.rec.KeyType)
			}
			if _, err := Unwrap(s, testCtx, g.ck, f.pq); err == nil {
				t.Fatal("wrong classical key accepted")
			}
			// share length rule per alg
			if _, err := Unwrap(s, testCtx, padKey{f.ck}, f.pq); err == nil || !strings.Contains(err.Error(), "classical share must be") {
				t.Fatalf("long share: %v", err)
			}
		})
	}
	// every key type refuses every other scheme's wrap with the alg mismatch
	for an, a := range fx {
		s, _ := Wrap(a.rec, testCtx, make([]byte, 32))
		for bn, b := range fx {
			if a.rec.KeyType == b.rec.KeyType {
				continue
			}
			if _, err := Unwrap(s, testCtx, b.ck, a.pq); err == nil || !strings.Contains(err.Error(), "does not match key type") {
				t.Fatalf("%s wrap / %s key: %v", an, bn, err)
			}
		}
	}
}

// TestRelabelledAlgFails: the alg string is not in the HKDF info; it is bound
// through the key type check and the classical_ct format/length (which is in
// the info). A wrap relabelled to another scheme of the same length class
// still cannot be opened.
func TestRelabelledAlgFails(t *testing.T) {
	x, p := newEC(t, "x25519"), newEC(t, "p256")
	s, _ := Wrap(x.rec, testCtx, make([]byte, 32))
	s.ClassicalAlg = AlgP256 // same share size (32)
	if _, err := Unwrap(s, testCtx, p.ck, x.pq); err == nil {
		t.Fatal("x25519 ct opened as p256")
	}
	if _, err := Unwrap(s, testCtx, x.ck, x.pq); err == nil || !strings.Contains(err.Error(), "does not match key type") {
		t.Fatalf("relabelled wrap with its own key: %v", err)
	}
}

// TestInfoIsUniform pins the HKDF info for every scheme: "nvolt/wrap/v2" ||
// len16(machine_id) || machine_id || len16(project) || project ||
// len16(environment) || environment || len16(classical_ct) || classical_ct ||
// len16(pq_ct) || pq_ct, no alg string; the AEAD AAD is the same bytes.
func TestInfoIsUniform(t *testing.T) {
	for name, f := range allSchemes(t) {
		mk := make([]byte, 32)
		rand.Read(mk)
		s, err := Wrap(f.rec, testCtx, mk)
		if err != nil {
			t.Fatal(err)
		}
		var info []byte
		info = append(info, "nvolt/wrap/v2"...)
		for _, fld := range [][]byte{[]byte("m1"), []byte("proj"), []byte("prod"), s.ClassicalCT, s.PQCT} {
			info = append(info, byte(len(fld)>>8), byte(len(fld)))
			info = append(info, fld...)
		}
		c, _ := f.ck.Recover(s.ClassicalCT)
		ss, _ := f.pq.Decapsulate(s.PQCT)
		kek, _ := hkdf.Key(sha256.New, append(append([]byte{}, c...), ss...), nil, string(info), 32)
		blk, _ := aes.NewCipher(kek)
		gcm, _ := cipher.NewGCM(blk)
		got, err := gcm.Open(nil, s.Nonce, s.Ciphertext, info)
		if err != nil || !bytes.Equal(got, mk) {
			t.Fatalf("%s: manual combiner failed: %v", name, err)
		}
	}
}
