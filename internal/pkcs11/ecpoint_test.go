package pkcs11

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/keytype"
)

func TestCurveTable(t *testing.T) {
	for _, c := range []struct {
		kt   string
		size int
		oid  string
	}{{"p256", 32, "1.2.840.10045.3.1.7"}, {"p384", 48, "1.3.132.0.34"}, {"p521", 66, "1.3.132.0.35"}} {
		cv, ok := CurveByKeyType(c.kt)
		if !ok || cv.Size != c.size || cv.OID.String() != c.oid {
			t.Fatalf("%s: %+v %v", c.kt, cv, ok)
		}
		var oid asn1.ObjectIdentifier
		if _, err := asn1.Unmarshal(cv.ECParams(), &oid); err != nil || oid.String() != c.oid {
			t.Fatalf("%s: ECParams %x", c.kt, cv.ECParams())
		}
	}
	if _, ok := CurveByKeyType("x25519"); ok {
		t.Fatal("x25519 is not a token EC curve")
	}
}

func ecKeyOn(t *testing.T, c ecdh.Curve) []byte {
	t.Helper()
	k, err := c.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey().Bytes()
}

// CKA_EC_POINT is a DER OCTET STRING around the uncompressed point per the
// spec; some tokens return the raw point. Both are accepted.
func TestParseECPointVariants(t *testing.T) {
	for _, kt := range []string{"p256", "p384", "p521"} {
		cv, _ := CurveByKeyType(kt)
		raw := ecKeyOn(t, cv.ecdh)
		der, err := asn1.Marshal(raw)
		if err != nil {
			t.Fatal(err)
		}
		for name, in := range map[string][]byte{"raw": raw, "der": der} {
			got, err := ParseECPoint(in, cv)
			if err != nil || !bytes.Equal(got, raw) {
				t.Fatalf("%s %s: %v", kt, name, err)
			}
		}
		// A raw point whose second byte happens to look like a DER length.
		tricky := append([]byte(nil), raw...)
		tricky[1] = byte(len(raw) - 2)
		if tricky[1] == raw[1] {
			// The generated X already starts with that byte (1 in 256): the point
			// would be unchanged and valid. Change it so it is off-curve.
			tricky[1] ^= 0xff
		}
		if _, err := ParseECPoint(tricky, cv); err == nil {
			// tricky is (almost surely) not on the curve; it must be refused,
			// never mis-read as DER.
			t.Fatalf("%s: off-curve point accepted", kt)
		}
		// Refusals: compressed, truncated, wrong curve, trailing data.
		comp := append([]byte{0x02}, raw[1:1+cv.Size]...)
		bad := map[string][]byte{
			"compressed": comp,
			"truncated":  raw[:len(raw)-1],
			"empty":      nil,
			"trailing":   append(append([]byte(nil), der...), 0),
		}
		for name, in := range bad {
			if _, err := ParseECPoint(in, cv); err == nil {
				t.Fatalf("%s %s accepted", kt, name)
			}
		}
	}
	p256, _ := CurveByKeyType("p256")
	p384, _ := CurveByKeyType("p384")
	if _, err := ParseECPoint(ecKeyOn(t, ecdh.P384()), p256); err == nil {
		t.Fatal("P-384 point accepted as P-256")
	}
	if _, err := ParseECPoint(ecKeyOn(t, ecdh.P256()), p384); err == nil {
		t.Fatal("P-256 point accepted as P-384")
	}
}

func TestParseECParams(t *testing.T) {
	p256, _ := CurveByKeyType("p256")
	if got := ParseECParams(p256.ECParams()); got.KeyType != "p256" || got.Name != "P-256" {
		t.Fatalf("p256: %+v", got)
	}
	k1, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 3, 132, 0, 10})
	if got := ParseECParams(k1); got.KeyType != "secp256k1" || got.OID != "1.3.132.0.10" {
		t.Fatalf("secp256k1: %+v", got)
	}
	bp, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 3, 36, 3, 3, 2, 8, 1, 1, 7})
	if got := ParseECParams(bp); got.KeyType != "ec" || got.OID != "1.3.36.3.3.2.8.1.1.7" {
		t.Fatalf("brainpool: %+v", got)
	}
	ed, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 3, 101, 112})
	if got := ParseECParams(ed); got.KeyType != "ed25519" {
		t.Fatalf("ed25519 oid: %+v", got)
	}
	x, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 3, 101, 110})
	if got := ParseECParams(x); got.KeyType != "x25519" {
		t.Fatalf("x25519 oid: %+v", got)
	}
	edName, _ := asn1.MarshalWithParams("edwards25519", "printable")
	if got := ParseECParams(edName); got.KeyType != "ed25519" {
		t.Fatalf("edwards25519 name: %+v", got)
	}
	xName, _ := asn1.MarshalWithParams("curve25519", "printable")
	if got := ParseECParams(xName); got.KeyType != "x25519" {
		t.Fatalf("curve25519 name: %+v", got)
	}
	if got := ParseECParams([]byte{0x30, 0x00}); got.KeyType != "ec" || got.OID != "" {
		t.Fatalf("explicit params: %+v", got)
	}
}

func TestECSPKIClassifies(t *testing.T) {
	for _, kt := range []string{"p256", "p384", "p521"} {
		cv, _ := CurveByKeyType(kt)
		raw := ecKeyOn(t, cv.ecdh)
		der, err := ECSPKI(cv, raw)
		if err != nil {
			t.Fatal(err)
		}
		got, bits, ok, reason := keytype.Classify(der)
		if got != kt || bits != cv.Bits || !ok {
			t.Fatalf("%s: %s %d %v %s", kt, got, bits, ok, reason)
		}
		if _, err := x509.ParsePKIXPublicKey(der); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDecodeULong(t *testing.T) {
	if v, ok := decodeULong([]byte{3, 0, 0, 0}); !ok || v != 3 {
		t.Fatal(v, ok)
	}
	if v, ok := decodeULong([]byte{0x40, 0, 0, 0, 0, 0, 0, 0}); !ok || v != 0x40 {
		t.Fatal(v, ok)
	}
	if _, ok := decodeULong([]byte{1, 2}); ok {
		t.Fatal("2 bytes accepted")
	}
}

func TestLeftPad(t *testing.T) {
	if got := LeftPad([]byte{1, 2}, 4); !bytes.Equal(got, []byte{0, 0, 1, 2}) {
		t.Fatalf("%x", got)
	}
	if got := LeftPad([]byte{1, 2, 3}, 3); !bytes.Equal(got, []byte{1, 2, 3}) {
		t.Fatalf("%x", got)
	}
	if got := LeftPad([]byte{1, 2, 3}, 2); got != nil {
		t.Fatalf("longer than size must be refused: %x", got)
	}
}

func TestKeyInfoDescribe(t *testing.T) {
	cases := map[string]KeyInfo{
		"RSA-2048":                       {Bits: 2048},
		"RSA (size hidden until login)":  {KeyType: "rsa"},
		"EC P-256":                       {KeyType: "p256", Bits: 256},
		"EC P-384":                       {KeyType: "p384", Bits: 384},
		"EC secp256k1":                   {KeyType: "secp256k1", Bits: 256},
		"EC curve 1.2.3":                 {KeyType: "ec", Curve: "1.2.3"},
		"EC (explicit curve parameters)": {KeyType: "ec"},
		"Ed25519":                        {KeyType: "ed25519"},
		"X25519":                         {KeyType: "x25519"},
		"key type 0x10":                  {KeyType: "unknown", CKKeyType: 0x10},
	}
	for want, ki := range cases {
		if got := ki.Describe(); got != want {
			t.Errorf("Describe(%+v) = %q, want %q", ki, got, want)
		}
	}
	if !strings.Contains((KeyInfo{}).Describe(), "RSA") {
		t.Fatal("legacy KeyInfo must describe as RSA")
	}
}
