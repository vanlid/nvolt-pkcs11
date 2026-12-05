package keyprovider

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/keytype"
	"github.com/iluxav/nvolt/pkg/types"
)

// LoadClassicalKey returns this machine's classical key for unwrapping, plus
// a close func:
//   - key_source secure-enclave (key_type p256): the Secure Enclave key, via
//     the nvolt-se helper and ~/.nvolt/se/<id>.key;
//   - key_source pkcs11 with an EC key_type (p256/p384/p521): ECDH on the
//     token (loadPKCS11ClassicalKey);
//   - key_source software with a path: the referenced (OpenSSH) key file;
//   - otherwise the RSA decrypter (software PEM or PKCS#11 token) adapted to
//     hybrid.ClassicalKey (v1 wraps and v2 rsa-oaep-sha256).
func LoadClassicalKey() (hybrid.ClassicalKey, func() error, error) {
	hp, err := vault.GetHomePaths()
	if err != nil {
		return nil, nil, err
	}
	if vault.FileExists(hp.MachineInfo) {
		mi, err := vault.LoadMachineInfoFromFile(hp.MachineInfo)
		if err != nil {
			return nil, nil, err
		}
		if mi.KeySource != nil && mi.KeySource.Source == types.KeySourceSecureEnclave {
			if mi.KeyType != "p256" {
				return nil, nil, fmt.Errorf("machine %s: key_source %s needs key_type p256, got %q", mi.ID, types.KeySourceSecureEnclave, mi.KeyType)
			}
			p, err := SEBlobPath(mi.ID)
			if err != nil {
				return nil, nil, err
			}
			ck, err := openSEKey(p)
			if err != nil {
				return nil, nil, err
			}
			return ck, func() error { return nil }, nil
		}
		if vault.IsKeyFileRef(mi.KeySource) {
			k, err := LoadMachineKeyFile(mi)
			if err != nil {
				return nil, nil, err
			}
			return k.Classical, func() error { return nil }, nil
		}
		if mi.KeySource != nil && mi.KeySource.Source == sourcePKCS11 && isTokenECKeyType(mi.KeyType) {
			return loadPKCS11ClassicalKey(mi.KeySource, mi.KeyType, mi.PublicKey)
		}
	}
	dec, closeFn, err := LoadDecrypter()
	if err != nil {
		return nil, nil, err
	}
	return vault.ClassicalKeyFromDecrypter(dec), closeFn, nil
}

// isTokenECKeyType reports whether kt is an EC key type a PKCS#11 token
// machine can have.
func isTokenECKeyType(kt string) bool {
	return kt == keytype.P256 || kt == keytype.P384 || kt == keytype.P521
}

// spkiFromPEM returns the DER of a PEM "PUBLIC KEY" block.
func spkiFromPEM(p string) ([]byte, error) {
	b, _ := pem.Decode([]byte(p))
	if b == nil || b.Type != "PUBLIC KEY" {
		return nil, errors.New("machine public key is not a PEM PUBLIC KEY block")
	}
	return b.Bytes, nil
}

// p256FromDER parses a PKIX P-256 public key.
func p256FromDER(der []byte) (*ecdh.PublicKey, error) {
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("parse P-256 public key: %w", err)
	}
	var epub *ecdh.PublicKey
	switch p := pub.(type) {
	case *ecdsa.PublicKey:
		if epub, err = p.ECDH(); err != nil {
			return nil, err
		}
	case *ecdh.PublicKey:
		epub = p
	default:
		return nil, errors.New("public key is not P-256")
	}
	if epub.Curve() != ecdh.P256() {
		return nil, errors.New("public key is not on P-256")
	}
	return epub, nil
}
