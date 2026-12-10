package sign

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

func seedN(start byte) []byte {
	s := make([]byte, SeedSize)
	for i := range s {
		s[i] = start + byte(i)
	}
	return s
}

func mustKey(t *testing.T, seed []byte) *PrivateKey {
	t.Helper()
	k, err := NewKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func mustSign(t *testing.T, k *PrivateKey, msg []byte) Signature {
	t.Helper()
	sig, err := k.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func TestNewKeyFromSeedDeterministic(t *testing.T) {
	a := mustKey(t, seedN(0))
	b := mustKey(t, seedN(0))
	c := mustKey(t, seedN(1))
	if !a.Public().Equal(b.Public()) {
		t.Fatal("same seed gave different public keys")
	}
	if a.Public().Equal(c.Public()) {
		t.Fatal("different seeds gave equal public keys")
	}
	if bytes.Equal(a.Public().Ed25519, c.Public().Ed25519) || bytes.Equal(a.Public().MLDSA65, c.Public().MLDSA65) {
		t.Fatal("a half is equal for different seeds")
	}
	if len(a.Public().Ed25519) != 32 || len(a.Public().MLDSA65) != mldsa65.PublicKeySize {
		t.Fatalf("public key sizes %d/%d", len(a.Public().Ed25519), len(a.Public().MLDSA65))
	}
}

func TestNewKeyFromSeedRejectsLength(t *testing.T) {
	for _, n := range []int{0, 31, 33} {
		_, err := NewKeyFromSeed(make([]byte, n))
		if err == nil || err.Error() != "sign: seed must be 32 bytes" {
			t.Fatalf("len %d: err %v", n, err)
		}
	}
}

func TestSignVerifyRoundTrip(t *testing.T) {
	k := mustKey(t, seedN(0))
	sig := mustSign(t, k, []byte("hello"))
	if len(sig.Ed25519) != 64 || len(sig.MLDSA65) != 3309 {
		t.Fatalf("signature sizes %d/%d", len(sig.Ed25519), len(sig.MLDSA65))
	}
	if err := Verify(k.Public(), []byte("hello"), sig); err != nil {
		t.Fatal(err)
	}
	if err := Verify(k.Public(), []byte("hellp"), sig); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("other message: %v", err)
	}
}

func TestVerifyNeedsBothEd25519(t *testing.T) {
	k := mustKey(t, seedN(0))
	sig := mustSign(t, k, []byte("hello"))
	sig.Ed25519 = bytes.Clone(sig.Ed25519)
	sig.Ed25519[5] ^= 0x01
	err := Verify(k.Public(), []byte("hello"), sig)
	if !errors.Is(err, ErrBadSignature) || err.Error() != "sign: ed25519 signature does not verify" {
		t.Fatalf("err %v", err)
	}
}

func TestVerifyNeedsBothMLDSA(t *testing.T) {
	k := mustKey(t, seedN(0))
	sig := mustSign(t, k, []byte("hello"))
	sig.MLDSA65 = bytes.Clone(sig.MLDSA65)
	sig.MLDSA65[100] ^= 0x01
	err := Verify(k.Public(), []byte("hello"), sig)
	if !errors.Is(err, ErrBadSignature) || err.Error() != "sign: ml-dsa-65 signature does not verify" {
		t.Fatalf("err %v", err)
	}
}

func TestVerifyNeedsBothMissingHalf(t *testing.T) {
	k := mustKey(t, seedN(0))
	msg := []byte("hello")
	good := mustSign(t, k, msg)
	cases := map[string]Signature{
		"no mldsa":        {Ed25519: good.Ed25519},
		"no ed25519":      {MLDSA65: good.MLDSA65},
		"empty":           {},
		"truncated mldsa": {Ed25519: good.Ed25519, MLDSA65: good.MLDSA65[:len(good.MLDSA65)-1]},
		"truncated ed":    {Ed25519: good.Ed25519[:63], MLDSA65: good.MLDSA65},
		"swapped halves":  {Ed25519: good.MLDSA65, MLDSA65: good.Ed25519},
	}
	for name, sig := range cases {
		err := Verify(k.Public(), msg, sig)
		if !errors.Is(err, ErrBadSignature) || err.Error() != "sign: malformed signature" {
			t.Fatalf("%s: err %v", name, err)
		}
	}
	// A malformed public key never verifies either.
	pub := k.Public()
	pub.MLDSA65 = nil
	if err := Verify(pub, msg, good); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("missing public half: %v", err)
	}
}

func TestVerifyMixedKeys(t *testing.T) {
	a := mustKey(t, seedN(0))
	b := mustKey(t, seedN(1))
	msg := []byte("hello")
	sa, sb := mustSign(t, a, msg), mustSign(t, b, msg)
	if err := Verify(a.Public(), msg, Signature{Ed25519: sa.Ed25519, MLDSA65: sb.MLDSA65}); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("A ed + B mldsa: %v", err)
	}
	if err := Verify(a.Public(), msg, Signature{Ed25519: sb.Ed25519, MLDSA65: sa.MLDSA65}); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("B ed + A mldsa: %v", err)
	}
	// Halves of two signatures over different messages do not combine.
	s2 := mustSign(t, a, []byte("other"))
	if err := Verify(a.Public(), msg, Signature{Ed25519: sa.Ed25519, MLDSA65: s2.MLDSA65}); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("halves from two messages: %v", err)
	}
}

func TestSignDeterministic(t *testing.T) {
	k := mustKey(t, seedN(0))
	s1 := mustSign(t, k, []byte("hello"))
	s2 := mustSign(t, k, []byte("hello"))
	if !bytes.Equal(s1.Ed25519, s2.Ed25519) || !bytes.Equal(s1.MLDSA65, s2.MLDSA65) {
		t.Fatal("signing is not deterministic")
	}
}

func TestMLDSAContextBound(t *testing.T) {
	k := mustKey(t, seedN(0))
	msg := []byte("hello")
	good := mustSign(t, k, msg)
	noCtx := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(k.ml, msg, nil, false, noCtx); err != nil {
		t.Fatal(err)
	}
	err := Verify(k.Public(), msg, Signature{Ed25519: good.Ed25519, MLDSA65: noCtx})
	if err == nil || err.Error() != "sign: ml-dsa-65 signature does not verify" {
		t.Fatalf("empty ctx signature: %v", err)
	}
}

func TestPublicKeyJSONRoundTrip(t *testing.T) {
	pub := mustKey(t, seedN(0)).Public()
	b, err := json.Marshal(pub)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(b), `{"ed25519":"`) || !strings.Contains(string(b), `","mldsa65":"`) {
		t.Fatalf("json %s", b[:40])
	}
	var got PublicKey
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if !got.Equal(pub) {
		t.Fatal("round trip changed the key")
	}
}

func TestPublicKeyJSONRejectsLengths(t *testing.T) {
	pub := mustKey(t, seedN(0)).Public()
	shortEd := PublicKey{Ed25519: pub.Ed25519[:31], MLDSA65: pub.MLDSA65}
	shortML := PublicKey{Ed25519: pub.Ed25519, MLDSA65: pub.MLDSA65[:100]}
	for want, p := range map[string]PublicKey{
		"sign: ed25519 public key must be 32 bytes":     shortEd,
		"sign: ml-dsa-65 public key must be 1952 bytes": shortML,
	} {
		b, err := json.Marshal(struct {
			Ed []byte `json:"ed25519"`
			ML []byte `json:"mldsa65"`
		}{p.Ed25519, p.MLDSA65})
		if err != nil {
			t.Fatal(err)
		}
		var got PublicKey
		err = json.Unmarshal(b, &got)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("want %q, got %v", want, err)
		}
	}
	var got PublicKey
	if err := json.Unmarshal([]byte(`{"ed25519":"!!"}`), &got); err == nil {
		t.Fatal("bad base64 accepted")
	}
}

// fingerprint of the key from seed 00..1f (pinned; also in testdata/vectors/signed/sign-derive.json).
const fingerprint0 = "SHA256:ncGWru7DQBhIlL21A6aBrVQ5DXcI3qJ1UPpOI1zL478="

func TestFingerprintStable(t *testing.T) {
	fp := mustKey(t, seedN(0)).Public().Fingerprint()
	if fp != fingerprint0 {
		t.Fatalf("fingerprint %s", fp)
	}
	if mustKey(t, seedN(1)).Public().Fingerprint() == fp {
		t.Fatal("fingerprint equal for another key")
	}
}

func TestWipe(t *testing.T) {
	k := mustKey(t, seedN(0))
	k.Wipe()
	if _, err := k.Sign([]byte("x")); err == nil || err.Error() != "sign: key wiped" {
		t.Fatalf("err %v", err)
	}
	k.Wipe() // idempotent
}

// An app may lock (Wipe) while a change is being signed: no race, and Sign
// fails once the key is wiped.
func TestWipeConcurrentWithSign(t *testing.T) {
	seed, _ := GenerateSeed()
	k, err := NewKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 20; i++ {
			k.Sign([]byte("m"))
		}
	}()
	k.Wipe()
	<-done
	if _, err := k.Sign([]byte("m")); err == nil {
		t.Fatal("sign after wipe")
	}
	var nilKey *PrivateKey
	if _, err := nilKey.Sign(nil); err == nil {
		t.Fatal("nil key signed")
	}
}
