package hybrid

import (
	"crypto/rand"
	"errors"
	"fmt"
)

// classicalInfoPrefix labels the classical-only wrap (wrap file scheme
// "classical-v1"). It differs from the hybrid label, so a key derived for one
// format can never open the other.
const classicalInfoPrefix = "nvolt/wrap/classical-v1"

// buildClassicalInfo is "nvolt/wrap/classical-v1" followed by, for each of
// machine_id, project, environment and classical_ct, a uint16 big-endian
// length and the bytes. It is both the HKDF info and the AES-GCM AAD.
func buildClassicalInfo(ctx Context, classicalCT []byte) ([]byte, error) {
	info := []byte(classicalInfoPrefix)
	for _, f := range [][]byte{[]byte(ctx.MachineID), []byte(ctx.Project), []byte(ctx.Environment), classicalCT} {
		if len(f) > 0xffff {
			return nil, errors.New("hybrid: context field too long")
		}
		info = append(info, byte(len(f)>>8), byte(len(f)))
		info = append(info, f...)
	}
	return info, nil
}

// classicalOnly reports whether a key type may use the classical-only wrap:
// the EC/X25519 schemes. RSA without ML-KEM keeps the upstream v1 format.
func classicalOnly(kt string) bool {
	sc, ok := schemes[kt]
	return ok && sc.curve != nil
}

// WrapClassical seals masterKey to an EC/X25519 recipient without ML-KEM
// (vault policy v1, machine without a pq block): KEK = HKDF-SHA256(ikm = c,
// salt = none, info = buildClassicalInfo(ctx, classical_ct), 32 bytes);
// AES-256-GCM with aad = info. r.PQPub is ignored; the returned Sealed has no
// pq part. RSA recipients are refused (they use the v1 wrap).
func WrapClassical(r Recipient, ctx Context, masterKey []byte) (*Sealed, error) {
	if len(masterKey) != MasterKeySize {
		return nil, fmt.Errorf("hybrid: master key must be %d bytes, got %d", MasterKeySize, len(masterKey))
	}
	if r.KeyType == "rsa" {
		return nil, errors.New("hybrid: classical-only wrap is for EC/X25519 keys; RSA without ML-KEM uses the v1 wrap")
	}
	if !classicalOnly(r.KeyType) {
		return nil, fmt.Errorf("hybrid: unknown key type %q", r.KeyType)
	}
	alg, c, classicalCT, err := encapClassical(r)
	if err != nil {
		return nil, err
	}
	defer clear(c)
	info, err := buildClassicalInfo(ctx, classicalCT)
	if err != nil {
		return nil, err
	}
	aead, err := newGCM(c, nil, info)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return &Sealed{ClassicalAlg: alg, ClassicalCT: classicalCT, Nonce: nonce,
		Ciphertext: aead.Seal(nil, nonce, masterKey, info)}, nil
}

// UnwrapClassical opens a classical-only wrap (no pq part). A wrap carrying a
// pq part is refused (it is a hybrid wrap; use Unwrap).
func UnwrapClassical(s *Sealed, ctx Context, ck ClassicalKey) ([]byte, error) {
	if s == nil {
		return nil, errors.New("hybrid: nil sealed wrap")
	}
	if ck == nil {
		return nil, errors.New("hybrid: missing key")
	}
	if s.PQAlg != "" || len(s.PQCT) != 0 {
		return nil, errors.New("hybrid: wrap has a pq part (a hybrid wrap; open it with Unwrap)")
	}
	if s.ClassicalAlg == AlgRSA {
		return nil, errors.New("hybrid: classical-only wrap cannot use rsa-oaep-sha256 (RSA without ML-KEM uses the v1 wrap)")
	}
	c, err := recoverClassical(s, ck)
	if err != nil {
		return nil, err
	}
	defer clear(c)
	info, err := buildClassicalInfo(ctx, s.ClassicalCT)
	if err != nil {
		return nil, err
	}
	aead, err := newGCM(c, nil, info)
	if err != nil {
		return nil, err
	}
	if len(s.Nonce) != aead.NonceSize() {
		return nil, errors.New("hybrid: bad nonce length")
	}
	mk, err := aead.Open(nil, s.Nonce, s.Ciphertext, info)
	if err != nil {
		return nil, errors.New("hybrid: authentication failed")
	}
	return mk, nil
}
