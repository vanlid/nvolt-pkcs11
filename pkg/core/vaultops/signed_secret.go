package vaultops

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/sign"
)

// secretAADLabel prefixes the AES-GCM AAD of a signed-vault secret.
const secretAADLabel = "pqvolt/secret/v1"

// secretAAD = "pqvolt/secret/v1" || lp16(project) || lp16(env) || lp16(key)
// || lp16(keyID): a ciphertext cannot be moved to another key, environment or
// project, or presented as another master key's.
func secretAAD(project, env, key, keyID string) []byte {
	b := []byte(secretAADLabel)
	for _, f := range []string{project, env, key, keyID} {
		b = append(b, byte(len(f)>>8), byte(len(f)))
		b = append(b, f...)
	}
	return b
}

// checkSecretNames refuses names secretAAD cannot encode (callers check the
// names; this keeps the exported Seal/Open safe).
func checkSecretNames(project, env, key string) error {
	for _, f := range []string{project, env, key} {
		if len(f) > 1024 {
			return errors.New("signed vault: name too long")
		}
	}
	return nil
}

func labelOf(project, env string) string {
	if project == "" {
		return env
	}
	return project + "/" + env
}

func id8(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

func staleSecretErr(key, label, have, current string) error {
	return members.Errorf([]error{ErrStaleKey, ErrUnverified},
		"signed vault: secret %s in %s is encrypted with an older key (%s, current %s): run 'pqvolt vault verify --fix' on a machine that held the old key",
		key, label, id8(have), id8(current))
}

// secretGCM is AES-256-GCM under sign.SecretKeyFromMaster(mk) (review 25.4
// A7: the master key is not used as the AES key itself).
func secretGCM(mk []byte) (cipher.AEAD, error) {
	sk, err := sign.SecretKeyFromMaster(mk)
	if err != nil {
		return nil, err
	}
	defer clear(sk)
	return newGCM(sk)
}

// SealSecretV3 encrypts value for a signed vault (AES-256-GCM under
// sign.SecretKeyFromMaster(mk), random 12-byte nonce, AAD secretAAD, key_id =
// sign.MasterKeyID(mk)). The result is unsigned.
func SealSecretV3(mk []byte, project, env, key, value string) ([]byte, error) {
	if err := checkSecretNames(project, env, key); err != nil {
		return nil, err
	}
	keyID, err := sign.MasterKeyID(mk)
	if err != nil {
		return nil, err
	}
	gcm, err := secretGCM(mk)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	pt := []byte(value)
	defer clear(pt)
	ct := gcm.Seal(nil, nonce, pt, secretAAD(project, env, key, keyID))
	return json.Marshal(model.SecretV3{
		Version: 3, KeyID: keyID,
		Data:  base64.StdEncoding.EncodeToString(ct),
		Nonce: base64.StdEncoding.EncodeToString(nonce),
	})
}

func parseSecretV3(lp string, data []byte) (*model.SecretV3, error) {
	var sec model.SecretV3
	if err := decodeContent(lp, data, &sec); err != nil {
		return nil, err
	}
	if sec.Version != 3 {
		return nil, members.Unverified("signed vault: %s: unsupported secret version %d", lp, sec.Version)
	}
	if !keyIDRE.MatchString(sec.KeyID) {
		return nil, members.Unverified("signed vault: %s: invalid key_id", lp)
	}
	return &sec, nil
}

// OpenSecretV3 decrypts a signed-vault secret (signatures are not checked
// here: RevealSecret does). A secret of another master key is refused with
// ErrStaleKey before decrypting.
func OpenSecretV3(data, mk []byte, project, env, key string) (string, error) {
	if err := checkSecretNames(project, env, key); err != nil {
		return "", err
	}
	lp := "secrets/" + env + "/" + key + secretSuffix
	if project != "" {
		lp = project + "/" + lp
	}
	sec, err := parseSecretV3(lp, data)
	if err != nil {
		return "", err
	}
	keyID, err := sign.MasterKeyID(mk)
	if err != nil {
		return "", err
	}
	if sec.KeyID != keyID {
		return "", staleSecretErr(key, labelOf(project, env), sec.KeyID, keyID)
	}
	ct, err1 := base64.StdEncoding.DecodeString(sec.Data)
	nonce, err2 := base64.StdEncoding.DecodeString(sec.Nonce)
	if err1 != nil || err2 != nil {
		return "", members.Unverified("signed vault: %s: malformed ciphertext", lp)
	}
	gcm, err := secretGCM(mk)
	if err != nil {
		return "", err
	}
	if len(nonce) != gcm.NonceSize() {
		return "", members.Unverified("signed vault: %s: invalid nonce size %d", lp, len(nonce))
	}
	pt, err := gcm.Open(nil, nonce, ct, secretAAD(project, env, key, keyID))
	if err != nil {
		return "", members.Unverified("signed vault: %s: does not decrypt for this project, environment and key", lp)
	}
	defer clear(pt)
	return string(pt), nil
}

func (s *Signed) secretLogical(env, key string) string {
	return s.prefix() + "secrets/" + env + "/" + key + secretSuffix
}

// verifySecret checks a secret file: member signature and env_sig by the
// environment key of the secret's key ID (current or an older key of the
// keyinfo history).
func (s *Signed) verifySecret(env, key string, data []byte, es *EnvState) (*model.SecretV3, error) {
	lp := s.secretLogical(env, key)
	if err := requireSig(lp, data); err != nil {
		return nil, err
	}
	sec, err := parseSecretV3(lp, data)
	if err != nil {
		return nil, err
	}
	pub, ok := es.keyFor(sec.KeyID)
	if !ok {
		if _, err := s.verifyMemberSig(lp, data); err != nil {
			return nil, err
		}
		return nil, members.Unverified("signed vault: %s: environment signature missing or wrong for %s", lp, es.Label)
	}
	if err := s.verifyEnvFile(lp, es.Label, data, pub); err != nil {
		return nil, err
	}
	return sec, nil
}

// PutSecret encrypts and signs secrets/<env>/<key>.enc.json under the
// environment's current master key mk (signed by by and the environment
// key) and verifies the result before returning it.
func (s *Signed) PutSecret(env, key, value string, mk []byte, by Signer) (SignedWrite, error) {
	if err := checkName("environment", env); err != nil {
		return SignedWrite{}, err
	}
	if err := checkName("key", key); err != nil {
		return SignedWrite{}, err
	}
	if err := s.checkBy(by); err != nil {
		return SignedWrite{}, err
	}
	es, err := s.writableEnvState(env)
	if err != nil {
		return SignedWrite{}, err
	}
	data, err := s.sealSigned(env, key, value, mk, es, by)
	if err != nil {
		return SignedWrite{}, err
	}
	return SignedWrite{Path: s.secretPath(env, key), Data: data}, nil
}

// sealSigned seals, signs and self-verifies one secret under mk, which must
// be es's current key.
func (s *Signed) sealSigned(env, key, value string, mk []byte, es *EnvState, by Signer) ([]byte, error) {
	envKey, keyID, err := envKeys(mk)
	if err != nil {
		return nil, err
	}
	defer envKey.Wipe()
	if keyID != es.KeyID {
		return nil, fmt.Errorf("signed vault: the master key is not %s's current key (%s, current %s)", es.Label, id8(keyID), id8(es.KeyID))
	}
	raw, err := SealSecretV3(mk, s.Project, env, key, value)
	if err != nil {
		return nil, err
	}
	data, err := s.signFile(raw, s.secretLogical(env, key), by, envKey)
	if err != nil {
		return nil, err
	}
	if _, err := s.verifySecret(env, key, data, es); err != nil {
		return nil, fmt.Errorf("signed vault: refusing to write a secret that does not verify: %w", err)
	}
	return data, nil
}

// RevealSecret verifies secrets/<env>/<key>.enc.json and decrypts it with
// mk. A secret encrypted under an older key gives ErrStaleKey.
func (s *Signed) RevealSecret(env, key string, mk []byte) (string, error) {
	if err := checkName("key", key); err != nil {
		return "", err
	}
	es, err := s.EnvState(env)
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(s.secretPath(env, key))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("secret %s not found in %s: %w", key, es.Label, err)
		}
		return "", err
	}
	sec, err := s.verifySecret(env, key, data, es)
	if err != nil {
		return "", err
	}
	if sec.KeyID != es.KeyID {
		return "", staleSecretErr(key, es.Label, sec.KeyID, es.KeyID)
	}
	return OpenSecretV3(data, mk, s.Project, env, key)
}
