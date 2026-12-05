package pkcs11

// Loader-neutral, pure-Go helpers for EC keys on tokens (rc2 items 19-20):
// the curves pqvolt can use, CKA_EC_PARAMS / CKA_EC_POINT parsing and the
// SubjectPublicKeyInfo a machine publishes. No build tag, so they are unit
// tested without a token.

import (
	"crypto/ecdh"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// Curve is an EC curve pqvolt can use on a PKCS#11 token (ECDH via
// CKM_ECDH1_DERIVE). Size is the field size in bytes: the length of the
// shared secret Z (x-coordinate) and of each coordinate in the point.
type Curve struct {
	KeyType string // machine key_type: p256, p384, p521
	Name    string // P-256, ...
	OID     asn1.ObjectIdentifier
	Size    int
	Bits    int
	ecdh    ecdh.Curve
}

// Curves are the NIST curves pqvolt supports on tokens. Whether a given
// token may use one is the key provider's capability table.
var Curves = []Curve{
	{KeyType: "p256", Name: "P-256", OID: asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}, Size: 32, Bits: 256, ecdh: ecdh.P256()},
	{KeyType: "p384", Name: "P-384", OID: asn1.ObjectIdentifier{1, 3, 132, 0, 34}, Size: 48, Bits: 384, ecdh: ecdh.P384()},
	{KeyType: "p521", Name: "P-521", OID: asn1.ObjectIdentifier{1, 3, 132, 0, 35}, Size: 66, Bits: 521, ecdh: ecdh.P521()},
}

// CurveByKeyType returns the token curve for a machine key type.
func CurveByKeyType(keyType string) (Curve, bool) {
	for _, c := range Curves {
		if c.KeyType == keyType {
			return c, true
		}
	}
	return Curve{}, false
}

// ECDH returns the Go curve (for software checks of token results).
func (c Curve) ECDH() ecdh.Curve { return c.ecdh }

// PointLen is the length of an uncompressed point (0x04 || X || Y).
func (c Curve) PointLen() int { return 1 + 2*c.Size }

// ECParams is the CKA_EC_PARAMS value for the curve: the DER-encoded
// namedCurve OID.
func (c Curve) ECParams() []byte {
	b, err := asn1.Marshal(c.OID)
	if err != nil {
		panic(err) // static OIDs
	}
	return b
}

// ECParamsInfo is what a token's CKA_EC_PARAMS says about a key's curve.
type ECParamsInfo struct {
	// KeyType is p256/p384/p521 for the supported NIST curves, secp256k1,
	// ed25519 or x25519 for those curves, or "ec" for any other (or
	// unparsable / explicit) parameters.
	KeyType string
	Name    string // P-256, ..., "" when unknown
	OID     string // dotted OID, "" for a curve given by name or explicit params
	Bits    int
}

var (
	oidSecp256k1 = asn1.ObjectIdentifier{1, 3, 132, 0, 10}
	oidEd25519   = asn1.ObjectIdentifier{1, 3, 101, 112}
	oidX25519    = asn1.ObjectIdentifier{1, 3, 101, 110}
	oidEd448     = asn1.ObjectIdentifier{1, 3, 101, 113}
	oidX448      = asn1.ObjectIdentifier{1, 3, 101, 111}
)

// ParseECParams classifies a CKA_EC_PARAMS value. PKCS#11 3.0 allows the
// Edwards/Montgomery curves as a namedCurve OID or as a PrintableString
// ("edwards25519", "curve25519"); both are recognised. Explicit curve
// parameters (an ECParameters SEQUENCE) are reported as "ec" without an OID.
func ParseECParams(der []byte) ECParamsInfo {
	var oid asn1.ObjectIdentifier
	if rest, err := asn1.Unmarshal(der, &oid); err == nil && len(rest) == 0 {
		for _, c := range Curves {
			if oid.Equal(c.OID) {
				return ECParamsInfo{KeyType: c.KeyType, Name: c.Name, OID: oid.String(), Bits: c.Bits}
			}
		}
		switch {
		case oid.Equal(oidSecp256k1):
			return ECParamsInfo{KeyType: "secp256k1", Name: "secp256k1", OID: oid.String(), Bits: 256}
		case oid.Equal(oidEd25519):
			return ECParamsInfo{KeyType: "ed25519", Name: "Ed25519", OID: oid.String(), Bits: 256}
		case oid.Equal(oidX25519):
			return ECParamsInfo{KeyType: "x25519", Name: "X25519", OID: oid.String(), Bits: 256}
		case oid.Equal(oidEd448):
			return ECParamsInfo{KeyType: "ed448", Name: "Ed448", OID: oid.String(), Bits: 448}
		case oid.Equal(oidX448):
			return ECParamsInfo{KeyType: "x448", Name: "X448", OID: oid.String(), Bits: 448}
		}
		return ECParamsInfo{KeyType: "ec", OID: oid.String()}
	}
	var name string
	if rest, err := asn1.Unmarshal(der, &name); err == nil && len(rest) == 0 {
		switch strings.ToLower(name) {
		case "edwards25519":
			return ECParamsInfo{KeyType: "ed25519", Name: "Ed25519", Bits: 256}
		case "curve25519":
			return ECParamsInfo{KeyType: "x25519", Name: "X25519", Bits: 256}
		case "edwards448":
			return ECParamsInfo{KeyType: "ed448", Name: "Ed448", Bits: 448}
		case "curve448":
			return ECParamsInfo{KeyType: "x448", Name: "X448", Bits: 448}
		}
		return ECParamsInfo{KeyType: "ec", Name: name}
	}
	return ECParamsInfo{KeyType: "ec"}
}

// ParseECPoint returns the uncompressed point (0x04 || X || Y) from a
// CKA_EC_POINT value. The spec form is a DER OCTET STRING around the point;
// some tokens return the bare point. The two are told apart by length (the
// bare point is exactly PointLen bytes, the DER form 2 or 3 bytes longer), so
// a bare point whose second byte looks like a DER length is never misread.
// The point must be on the curve (checked with crypto/ecdh); compressed
// points are refused.
func ParseECPoint(v []byte, c Curve) ([]byte, error) {
	n := c.PointLen()
	var pt []byte
	switch {
	case len(v) == n:
		pt = v
	case len(v) > n && len(v) <= n+4 && v[0] == 0x04:
		var inner []byte
		rest, err := asn1.Unmarshal(v, &inner)
		if err != nil || len(rest) != 0 {
			return nil, fmt.Errorf("CKA_EC_POINT: not a DER OCTET STRING of a %s point", c.Name)
		}
		pt = inner
	default:
		return nil, fmt.Errorf("CKA_EC_POINT: %d bytes is not an uncompressed %s point", len(v), c.Name)
	}
	if len(pt) != n || pt[0] != 0x04 {
		return nil, fmt.Errorf("CKA_EC_POINT: not an uncompressed %s point", c.Name)
	}
	if _, err := c.ecdh.NewPublicKey(pt); err != nil {
		return nil, fmt.Errorf("CKA_EC_POINT: invalid %s point: %w", c.Name, err)
	}
	return append([]byte(nil), pt...), nil
}

// ECSPKI returns the SubjectPublicKeyInfo DER of an uncompressed point on c,
// the public key a machine publishes (PEM "PUBLIC KEY").
func ECSPKI(c Curve, point []byte) ([]byte, error) {
	pub, err := c.ecdh.NewPublicKey(point)
	if err != nil {
		return nil, fmt.Errorf("%s public key: %w", c.Name, err)
	}
	return x509.MarshalPKIXPublicKey(pub)
}

// LeftPad returns z left-padded with zeros to size bytes, or nil when z is
// longer than size. A TPM returns Z as a TPM2B, which may drop leading zero
// bytes; the hybrid combiner needs exactly the field size.
func LeftPad(z []byte, size int) []byte {
	if len(z) > size {
		return nil
	}
	out := make([]byte, size)
	copy(out[size-len(z):], z)
	return out
}

// decodeULong decodes a CK_ULONG attribute value of either ABI width (4
// bytes on Windows, 8 elsewhere), little-endian as every supported platform.
func decodeULong(b []byte) (uintptr, bool) {
	switch len(b) {
	case 4:
		return uintptr(binary.LittleEndian.Uint32(b)), true
	case 8:
		return uintptr(binary.LittleEndian.Uint64(b)), true
	}
	return 0, false
}

// errNoECPoint is returned when neither half of an EC key exposes CKA_EC_POINT.
var errNoECPoint = errors.New("the token does not expose the EC public point (CKA_EC_POINT)")

// KeyTypeECHidden is the KeyInfo.KeyType of an EC key whose curve cannot be
// read before login (wolfPKCS11 TPM token, see listKeysOnToken).
const KeyTypeECHidden = "ec-hidden"

// Describe renders the key's type and size for listings: "RSA-2048",
// "EC P-256", "Ed25519", "EC secp256k1", "key type 0x..".
func (k KeyInfo) Describe() string {
	switch k.KeyType {
	case "", "rsa":
		if k.Bits > 0 {
			return fmt.Sprintf("RSA-%d", k.Bits)
		}
		return "RSA (size hidden until login)"
	case "p256":
		return "EC P-256"
	case "p384":
		return "EC P-384"
	case "p521":
		return "EC P-521"
	case "secp256k1":
		return "EC secp256k1"
	case KeyTypeECHidden:
		return "EC (curve hidden until login)"
	case "ec":
		if k.Curve != "" {
			return "EC curve " + k.Curve
		}
		return "EC (explicit curve parameters)"
	case "ed25519":
		return "Ed25519"
	case "x25519":
		return "X25519"
	case "ed448":
		return "Ed448"
	case "x448":
		return "X448"
	}
	return fmt.Sprintf("key type 0x%x", k.CKKeyType)
}
