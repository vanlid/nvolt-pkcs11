// Package keytype classifies a public key (SubjectPublicKeyInfo DER) into the
// machine key types pqvolt can wrap to: "rsa" (2048 bits or more), "p256" and
// "p384". Everything else is reported as unsupported with a human-readable
// reason, for scheme selection and refusal messages (PKCS#11 list/generate,
// machine add). Pure Go, no I/O.
package keytype

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
)

// Machine key types (types.MachineInfo.KeyType; "" means RSA).
const (
	RSA  = "rsa"
	P256 = "p256"
	P384 = "p384"
)

// MinRSABits is the smallest RSA modulus pqvolt wraps to.
const MinRSABits = 2048

// MaxRSABits is the largest RSA modulus pqvolt accepts (Go's x509 limit).
const MaxRSABits = 8192

// Ed25519Reason is the refusal text for Ed25519 and X25519 keys.
const Ed25519Reason = "Ed25519/X25519 keys are not supported (no ECDH wrap scheme for them in pqvolt; " +
	"YubiKey 5.7+ only, no TPM support): use an RSA (2048/3072/4096), P-256 or P-384 key"

var (
	oidRSA         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidRSAPSS      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
	oidECPublicKey = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidX25519      = asn1.ObjectIdentifier{1, 3, 101, 110}
	oidEd25519     = asn1.ObjectIdentifier{1, 3, 101, 112}

	curveNames = map[string]struct {
		name string
		bits int
	}{
		"1.2.840.10045.3.1.7": {"P-256", 256},
		"1.3.132.0.34":        {"P-384", 384},
		"1.3.132.0.35":        {"P-521", 521},
		"1.3.132.0.10":        {"secp256k1", 256},
	}
)

type spkiHead struct {
	Alg pkix.AlgorithmIdentifier
	Pub asn1.BitString
}

// Classify reports the machine key type of an SPKI DER public key.
//
// Supported: RSA with MinRSABits..MaxRSABits bits -> "rsa" (bits = modulus
// size); EC P-256 -> "p256" (256); EC P-384 -> "p384" (384). Unsupported keys
// return supported=false, a descriptive keyType ("rsa" for a too-small RSA
// key, "ed25519", "x25519", "p521", "secp256k1", "ec" for another curve,
// "unknown" otherwise), the size when known, and the reason.
func Classify(spkiDER []byte) (keyType string, bits int, supported bool, reason string) {
	var head spkiHead
	rest, err := asn1.Unmarshal(spkiDER, &head)
	if err != nil || len(rest) != 0 {
		return "unknown", 0, false, "not a valid SubjectPublicKeyInfo (PUBLIC KEY) DER"
	}
	alg := head.Alg.Algorithm
	switch {
	case alg.Equal(oidEd25519):
		return "ed25519", 256, false, Ed25519Reason
	case alg.Equal(oidX25519):
		return "x25519", 256, false, Ed25519Reason
	case alg.Equal(oidRSAPSS):
		return RSA, 0, false, "RSA-PSS-only keys (id-RSASSA-PSS) cannot decrypt: use a plain rsaEncryption key"
	case alg.Equal(oidRSA):
		pub, err := x509.ParsePKIXPublicKey(spkiDER)
		if err != nil {
			return RSA, 0, false, fmt.Sprintf("bad RSA public key: %v", err)
		}
		rpub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return RSA, 0, false, "bad RSA public key"
		}
		n := rpub.N.BitLen()
		if n < MinRSABits {
			return RSA, n, false, fmt.Sprintf("RSA-%d is too small (pqvolt needs at least %d bits)", n, MinRSABits)
		}
		if n > MaxRSABits {
			return RSA, n, false, fmt.Sprintf("RSA-%d is too large (pqvolt supports at most %d bits)", n, MaxRSABits)
		}
		return RSA, n, true, ""
	case alg.Equal(oidECPublicKey):
		var curve asn1.ObjectIdentifier
		if _, err := asn1.Unmarshal(head.Alg.Parameters.FullBytes, &curve); err != nil {
			return "ec", 0, false, "EC key without a named curve is not supported"
		}
		cn := curveNames[curve.String()]
		switch cn.name {
		case "P-256", "P-384":
			kt := P256
			want := elliptic.P256()
			if cn.name == "P-384" {
				kt, want = P384, elliptic.P384()
			}
			if !ecOnCurve(spkiDER, want) {
				return kt, cn.bits, false, fmt.Sprintf("bad %s public key", cn.name)
			}
			return kt, cn.bits, true, ""
		case "P-521":
			return "p521", cn.bits, false, "EC curve P-521 is not supported: use a P-256 or P-384 key"
		case "secp256k1":
			return "secp256k1", cn.bits, false, "EC curve secp256k1 is not supported: use a P-256 or P-384 key"
		}
		return "ec", 0, false, fmt.Sprintf("EC curve %s is not supported: use a P-256 or P-384 key", curve)
	}
	return "unknown", 0, false, fmt.Sprintf("public key algorithm %s is not supported: use an RSA (2048/3072/4096), P-256 or P-384 key", alg)
}

// ecOnCurve parses the SPKI and checks the point is a valid key on curve c.
func ecOnCurve(der []byte, c elliptic.Curve) bool {
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return false
	}
	switch p := pub.(type) {
	case *ecdsa.PublicKey:
		if p.Curve != c {
			return false
		}
		_, err := p.ECDH()
		return err == nil
	case *ecdh.PublicKey:
		return (c == elliptic.P256() && p.Curve() == ecdh.P256()) || (c == elliptic.P384() && p.Curve() == ecdh.P384())
	}
	return false
}

// SchemeFor returns the hybrid-v1 classical algorithm of a supported machine
// key type: rsa -> "rsa-oaep-sha256", p256 -> "p256-ecdh", p384 -> "p384-ecdh".
func SchemeFor(keyType string) (string, error) {
	switch keyType {
	case RSA, "":
		return "rsa-oaep-sha256", nil
	case P256:
		return "p256-ecdh", nil
	case P384:
		return "p384-ecdh", nil
	}
	return "", fmt.Errorf("no wrap scheme for key type %q", keyType)
}
