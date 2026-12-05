// Package keyprovider abstracts loading the machine's private-key decrypter,
// so callers don't need to know whether the key lives in a software PEM file
// or on a PKCS#11-backed hardware token (e.g. a YubiKey).
package keyprovider

import (
	"crypto"
	"errors"
	"fmt"

	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/types"
)

// sourcePKCS11 identifies a hardware-token-backed key source in machine.json's
// key_source.source field (vs. the default software-file-backed source).
const sourcePKCS11 = "pkcs11"

// LoadDecrypter returns the decrypter for THIS machine plus a close func.
// It reads the machine key-source from machine.json; absent source ⇒ software.
func LoadDecrypter() (crypto.Decrypter, func() error, error) {
	src, err := loadKeySource()
	if err != nil {
		return nil, nil, err
	}
	switch src.Source {
	case sourcePKCS11:
		if mi, err := vault.LoadMachineInfo(); err == nil && isTokenECKeyType(mi.KeyType) {
			// Never fall back to an RSA decrypter for an EC token machine.
			return nil, nil, fmt.Errorf("this machine's key is an EC %s key on a PKCS#11 token, not an RSA decrypter (use LoadClassicalKey)", mi.KeyType)
		}
		return loadPKCS11Decrypter(&src) // Task 6
	case types.KeySourceSecureEnclave:
		// Never fall back to a software RSA key for a P-256 machine.
		return nil, nil, errors.New("this machine's key is a P-256 Secure Enclave key, not an RSA decrypter (use LoadClassicalKey)")
	default:
		if vault.IsKeyFileRef(&src) {
			k, err := loadThisMachineKeyFile()
			if err != nil {
				return nil, nil, err
			}
			if k.RSA() == nil {
				return nil, nil, fmt.Errorf("this machine's key is a %s key file, not an RSA decrypter (use LoadClassicalKey)", k.KeyType)
			}
			return k.RSA(), func() error { return nil }, nil
		}
		return loadSoftwareDecrypter()
	}
}
