package sign

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
)

const (
	labelEnvSeed     = "pqvolt/env-signing-seed/v1"
	labelMasterKeyID = "pqvolt/master-key-id/v1"
	labelVaultID     = "pqvolt/vault-id/v1"
	labelSecretKey   = "pqvolt/secret-key/v1"

	masterKeySize = 32
)

// VaultIDPrefix starts every vault ID.
const VaultIDPrefix = "pqv1-"

var (
	errMasterKeyLen = errors.New("sign: master key must be 32 bytes")
	vaultIDRe       = regexp.MustCompile(`^pqv1-[a-z2-7]{52}$`)
	vaultIDEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)
)

// EnvSeedFromMaster derives an environment's signing seed from its 32-byte
// master key: HKDF-SHA256(masterKey, salt nil, "pqvolt/env-signing-seed/v1").
// The label binds no project or environment name: the master key is random
// per environment, and a rename must not change the key.
func EnvSeedFromMaster(masterKey []byte) ([]byte, error) {
	if len(masterKey) != masterKeySize {
		return nil, errMasterKeyLen
	}
	return derive(masterKey, labelEnvSeed)
}

// EnvKeyFromMaster is NewKeyFromSeed(EnvSeedFromMaster(masterKey)); the
// intermediate seed is cleared.
func EnvKeyFromMaster(masterKey []byte) (*PrivateKey, error) {
	seed, err := EnvSeedFromMaster(masterKey)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	return NewKeyFromSeed(seed)
}

// SecretKeyFromMaster derives the AES-256-GCM key for an environment's
// signed-vault secrets: HKDF-SHA256(masterKey, salt nil,
// "pqvolt/secret-key/v1"). The master key itself is never an AES key in a
// signed vault (review 25.4 A7: one key per use; it also feeds the env
// signing seed and MasterKeyID).
func SecretKeyFromMaster(masterKey []byte) ([]byte, error) {
	if len(masterKey) != masterKeySize {
		return nil, errMasterKeyLen
	}
	return derive(masterKey, labelSecretKey)
}

// MasterKeyID identifies a master key without revealing it:
// lowercase hex of HMAC-SHA256(key = masterKey, msg = "pqvolt/master-key-id/v1"),
// truncated to 32 characters (128 bits).
func MasterKeyID(masterKey []byte) (string, error) {
	if len(masterKey) != masterKeySize {
		return "", errMasterKeyLen
	}
	m := hmac.New(sha256.New, masterKey)
	m.Write([]byte(labelMasterKeyID))
	return hex.EncodeToString(m.Sum(nil))[:32], nil
}

// VaultID is the ID of the vault whose genesis root key is root:
// "pqv1-" + lowercase unpadded base32 of SHA-256("pqvolt/vault-id/v1" ||
// lp16(ed25519) || lp16(mldsa65)), 52 characters [a-z2-7]. It is "" for a
// malformed public key.
func VaultID(root PublicKey) string {
	h, ok := root.digest(labelVaultID)
	if !ok {
		return ""
	}
	return VaultIDPrefix + strings.ToLower(vaultIDEncoding.EncodeToString(h[:]))
}

// CheckVaultID accepts only the exact form VaultID produces.
func CheckVaultID(id string) error {
	if !vaultIDRe.MatchString(id) {
		return errors.New("sign: invalid vault ID")
	}
	return nil
}

// ShortVaultID is the display form a person compares by eye: the first 20
// characters after the prefix (100 bits), uppercase, in groups of 4 joined by
// "-" (e.g. "ABCD-EFGH-IJKL-MNOP-QRST"). Code always compares full IDs. It does
// not validate id (use CheckVaultID); a shorter body gives a shorter form.
func ShortVaultID(id string) string {
	body := strings.ToUpper(strings.TrimPrefix(id, VaultIDPrefix))
	if len(body) > 20 {
		body = body[:20]
	}
	var groups []string
	for len(body) > 4 {
		groups = append(groups, body[:4])
		body = body[4:]
	}
	if body != "" {
		groups = append(groups, body)
	}
	return strings.Join(groups, "-")
}
