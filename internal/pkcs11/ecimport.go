package pkcs11

// EC private-key import (C_CreateObject), rc2 item 20C amended: an existing
// ECDSA SSH key (ecdsa-sha2-nistp256/384/521) is put onto a token as an ECDH
// key. Only the encoding lives here (no build tag, testable everywhere); the
// loaders' ImportECPrivateKey are in session_ecimport.go (purego) and
// session_ecimport_cgo.go (tpm_static).

import (
	"crypto/ecdh"
	"errors"
	"fmt"
)

// Cryptoki values for EC keys (PKCS#11 2.40). Unexported so they never clash
// with exported names the EC provider may add.
const (
	ckkEC       uintptr = 0x00000003 // CKK_EC (CKK_ECDSA)
	ckaValue    uintptr = 0x00000011 // CKA_VALUE
	ckaDerive   uintptr = 0x0000010C // CKA_DERIVE
	ckaECParams uintptr = 0x00000180 // CKA_EC_PARAMS
	ckaECPoint  uintptr = 0x00000181 // CKA_EC_POINT
)

// Named-curve OIDs, DER encoded (CKA_EC_PARAMS = ECParameters namedCurve).
var (
	oidP256 = []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07} // 1.2.840.10045.3.1.7
	oidP384 = []byte{0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22}                   // 1.3.132.0.34
	oidP521 = []byte{0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23}                   // 1.3.132.0.35
)

// ecImportAttrs returns the CKA_EC_PARAMS, CKA_VALUE (big-endian scalar,
// field size) and CKA_EC_POINT (DER OCTET STRING of the uncompressed point)
// of priv, plus a display name. Only the NIST curves: an X25519 key is
// refused (no PKCS#11 token nvolt targets holds one as an ECDH key).
func ecImportAttrs(priv *ecdh.PrivateKey) (params, value, point []byte, name string, err error) {
	if priv == nil {
		return nil, nil, nil, "", errors.New("pkcs11: no EC private key")
	}
	switch priv.Curve() {
	case ecdh.P256():
		params, name = oidP256, "P-256"
	case ecdh.P384():
		params, name = oidP384, "P-384"
	case ecdh.P521():
		params, name = oidP521, "P-521"
	default:
		return nil, nil, nil, "", errors.New("pkcs11: only P-256, P-384 and P-521 EC keys can be imported onto a token")
	}
	return params, priv.Bytes(), derOctetString(priv.PublicKey().Bytes()), name, nil
}

// derOctetString wraps b in a DER OCTET STRING (definite length).
func derOctetString(b []byte) []byte {
	n := len(b)
	var hdr []byte
	switch {
	case n < 0x80:
		hdr = []byte{0x04, byte(n)}
	case n < 0x100:
		hdr = []byte{0x04, 0x81, byte(n)}
	default:
		hdr = []byte{0x04, 0x82, byte(n >> 8), byte(n)}
	}
	return append(hdr, b...)
}

// ecImportError explains a refused EC import.
func ecImportError(curve, code string, unsupported bool) error {
	if unsupported {
		return fmt.Errorf("C_CreateObject: %s: this token does not support PKCS#11 "+
			"key import; import the key with the device's own tool instead, e.g.:\n"+
			"  ykman piv keys import <slot> key.pem", code)
	}
	return fmt.Errorf("C_CreateObject (%s EC key): %s: the token refused the key "+
		"(many tokens hold only P-256/P-384 EC keys, and some refuse imported keys)", curve, code)
}
