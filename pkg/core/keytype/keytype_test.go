package keytype

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"strings"
	"sync"
	"testing"
)

func spki(t *testing.T, pub any) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

var (
	rsaOnce sync.Once
	rsaKeys map[int]*rsa.PrivateKey
)

func rsaKey(t *testing.T, bits int) *rsa.PublicKey {
	t.Helper()
	rsaOnce.Do(func() {
		rsaKeys = map[int]*rsa.PrivateKey{}
		for _, b := range []int{1024, 2048, 3072, 4096} {
			k, err := rsa.GenerateKey(rand.Reader, b)
			if err != nil {
				panic(err)
			}
			rsaKeys[b] = k
		}
	})
	return &rsaKeys[bits].PublicKey
}

// rawECSPKI builds an EC SPKI with an arbitrary curve OID (x509 cannot
// marshal curves it does not know, e.g. secp256k1).
func rawECSPKI(t *testing.T, curve asn1.ObjectIdentifier, pointLen int) []byte {
	t.Helper()
	params, err := asn1.Marshal(curve)
	if err != nil {
		t.Fatal(err)
	}
	pt := make([]byte, pointLen)
	pt[0] = 4
	der, err := asn1.Marshal(struct {
		Alg pkix.AlgorithmIdentifier
		Pub asn1.BitString
	}{pkix.AlgorithmIdentifier{Algorithm: oidECPublicKey, Parameters: asn1.RawValue{FullBytes: params}},
		asn1.BitString{Bytes: pt, BitLength: 8 * pointLen}})
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestClassifySupported(t *testing.T) {
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	e256, _ := ecdh.P256().GenerateKey(rand.Reader)
	e384, _ := ecdh.P384().GenerateKey(rand.Reader)
	p521, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	e521, _ := ecdh.P521().GenerateKey(rand.Reader)
	x, _ := ecdh.X25519().GenerateKey(rand.Reader)
	for _, tc := range []struct {
		name string
		der  []byte
		kt   string
		bits int
	}{
		{"rsa2048", spki(t, rsaKey(t, 2048)), RSA, 2048},
		{"rsa3072", spki(t, rsaKey(t, 3072)), RSA, 3072},
		{"rsa4096", spki(t, rsaKey(t, 4096)), RSA, 4096},
		{"p256-ecdsa", spki(t, &p256.PublicKey), P256, 256},
		{"p256-ecdh", spki(t, e256.PublicKey()), P256, 256},
		{"p384-ecdsa", spki(t, &p384.PublicKey), P384, 384},
		{"p384-ecdh", spki(t, e384.PublicKey()), P384, 384},
		{"p521-ecdsa", spki(t, &p521.PublicKey), P521, 521},
		{"p521-ecdh", spki(t, e521.PublicKey()), P521, 521},
		{"x25519", spki(t, x.PublicKey()), X25519, 256},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kt, bits, ok, reason := Classify(tc.der)
			if kt != tc.kt || bits != tc.bits || !ok || reason != "" {
				t.Fatalf("got (%q, %d, %v, %q), want (%q, %d, true, \"\")", kt, bits, ok, reason, tc.kt, tc.bits)
			}
		})
	}
}

func TestClassifyUnsupported(t *testing.T) {
	ed, _, _ := ed25519.GenerateKey(rand.Reader)
	for _, tc := range []struct {
		name   string
		der    []byte
		kt     string
		bits   int
		reason string
	}{
		{"rsa1024", spki(t, rsaKey(t, 1024)), RSA, 1024, "RSA-1024 is too small (pqvolt needs at least 2048 bits)"},
		{"ed25519", spki(t, ed), "ed25519", 256, "Ed25519 keys are not supported"},
		{"secp256k1", rawECSPKI(t, asn1.ObjectIdentifier{1, 3, 132, 0, 10}, 65), "secp256k1", 256, "EC curve secp256k1 is not supported"},
		{"unknown-curve", rawECSPKI(t, asn1.ObjectIdentifier{1, 2, 3, 4}, 65), "ec", 0, "EC curve 1.2.3.4 is not supported"},
		{"garbage", []byte("nope"), "unknown", 0, "not a valid SubjectPublicKeyInfo"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kt, bits, ok, reason := Classify(tc.der)
			if ok || kt != tc.kt || bits != tc.bits || !strings.Contains(reason, tc.reason) {
				t.Fatalf("got (%q, %d, %v, %q), want (%q, %d, false, ~%q)", kt, bits, ok, reason, tc.kt, tc.bits, tc.reason)
			}
		})
	}
}

func TestClassifyUnknownAlgorithm(t *testing.T) {
	der, err := asn1.Marshal(struct {
		Alg pkix.AlgorithmIdentifier
		Pub asn1.BitString
	}{pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 3, 101, 113}}, asn1.BitString{Bytes: make([]byte, 57), BitLength: 456}})
	if err != nil {
		t.Fatal(err)
	}
	kt, _, ok, reason := Classify(der)
	if ok || kt != "unknown" || !strings.Contains(reason, "1.3.101.113") {
		t.Fatalf("got %q %v %q", kt, ok, reason)
	}
}

func TestSchemeFor(t *testing.T) {
	for kt, want := range map[string]string{RSA: "rsa-oaep-sha256", P256: "p256-ecdh", P384: "p384-ecdh", P521: "p521-ecdh", X25519: "x25519"} {
		if got, err := SchemeFor(kt); err != nil || got != want {
			t.Errorf("%s: %q %v", kt, got, err)
		}
	}
	if _, err := SchemeFor("ed25519"); err == nil {
		t.Error("ed25519 accepted")
	}
}
