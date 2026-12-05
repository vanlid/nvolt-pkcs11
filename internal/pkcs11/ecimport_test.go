package pkcs11

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"testing"
)

func TestECImportAttrs(t *testing.T) {
	for _, tc := range []struct {
		curve ecdh.Curve
		oid   asn1.ObjectIdentifier
		name  string
		size  int
	}{
		{ecdh.P256(), asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}, "P-256", 32},
		{ecdh.P384(), asn1.ObjectIdentifier{1, 3, 132, 0, 34}, "P-384", 48},
		{ecdh.P521(), asn1.ObjectIdentifier{1, 3, 132, 0, 35}, "P-521", 66},
	} {
		k, _ := tc.curve.GenerateKey(rand.Reader)
		params, value, point, name, err := ecImportAttrs(k)
		if err != nil || name != tc.name {
			t.Fatalf("%s: %v %q", tc.name, err, name)
		}
		var oid asn1.ObjectIdentifier
		if rest, err := asn1.Unmarshal(params, &oid); err != nil || len(rest) != 0 || !oid.Equal(tc.oid) {
			t.Fatalf("%s params: %v %v", tc.name, oid, err)
		}
		if len(value) != tc.size || !bytes.Equal(value, k.Bytes()) {
			t.Fatalf("%s value length %d", tc.name, len(value))
		}
		var pt []byte
		if rest, err := asn1.Unmarshal(point, &pt); err != nil || len(rest) != 0 || !bytes.Equal(pt, k.PublicKey().Bytes()) {
			t.Fatalf("%s point: %v", tc.name, err)
		}
	}
	x, _ := ecdh.X25519().GenerateKey(rand.Reader)
	if _, _, _, _, err := ecImportAttrs(x); err == nil {
		t.Fatal("X25519 accepted")
	}
	_ = x509.ECDSAWithSHA256
}
