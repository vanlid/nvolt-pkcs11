// Package sign implements the hybrid signatures of signed vaults: an Ed25519
// and an ML-DSA-65 (FIPS 204) key pair, both derived from one 32-byte seed. A
// hybrid signature is valid only if BOTH halves verify.
//
// Pure Go, no I/O. The derivations, labels and encodings are frozen at the
// 1.0.25.4 release and pinned by the TEST-ONLY vectors in
// testdata/vectors/signed.
package sign

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// SeedSize is the length of a signing seed.
const SeedSize = 32

// MLDSAContext is the FIPS 204 context string of every ML-DSA-65 signature.
const MLDSAContext = "pqvolt/v1"

const (
	labelEd25519     = "pqvolt/sign/ed25519/v1"
	labelMLDSA65     = "pqvolt/sign/ml-dsa-65/v1"
	labelFingerprint = "pqvolt/sign-pub/v1"

	ed25519SigSize = ed25519.SignatureSize
	mldsaSigSize   = mldsa65.SignatureSize
)

// ErrBadSignature is wrapped by every verification failure of Verify.
var ErrBadSignature = errors.New("sign: signature does not verify")

var (
	errEdBad     error = sigErr("sign: ed25519 signature does not verify")
	errMLBad     error = sigErr("sign: ml-dsa-65 signature does not verify")
	errMalformed error = sigErr("sign: malformed signature")
)

// sigErr is a verification error with its own text that wraps ErrBadSignature.
type sigErr string

func (e sigErr) Error() string { return string(e) }
func (e sigErr) Unwrap() error { return ErrBadSignature }

// PublicKey is the public half of a hybrid signing key: an Ed25519 public key
// (32 bytes) and a packed ML-DSA-65 public key (1952 bytes). Its JSON form is
// {"ed25519": "<base64>", "mldsa65": "<base64>"}.
type PublicKey struct {
	Ed25519 []byte
	MLDSA65 []byte
}

// Signature is a hybrid signature: Ed25519 (64 bytes) and ML-DSA-65 (3309 bytes).
type Signature struct {
	Ed25519 []byte
	MLDSA65 []byte
}

// PrivateKey is a hybrid signing key derived from a seed (NewKeyFromSeed).
// Sign and Wipe may run concurrently (an app locking while a change is
// signed): Wipe waits for a running Sign, and Sign fails after Wipe.
type PrivateKey struct {
	mu  sync.RWMutex
	ed  ed25519.PrivateKey
	ml  *mldsa65.PrivateKey
	pub PublicKey
}

type publicKeyJSON struct {
	Ed25519 []byte `json:"ed25519"`
	MLDSA65 []byte `json:"mldsa65"`
}

// MarshalJSON encodes both halves as standard base64.
func (p PublicKey) MarshalJSON() ([]byte, error) {
	return json.Marshal(publicKeyJSON{p.Ed25519, p.MLDSA65})
}

// UnmarshalJSON decodes both halves and checks their lengths.
func (p *PublicKey) UnmarshalJSON(b []byte) error {
	var j publicKeyJSON
	if err := json.Unmarshal(b, &j); err != nil {
		return err
	}
	q := PublicKey{Ed25519: j.Ed25519, MLDSA65: j.MLDSA65}
	if err := q.check(); err != nil {
		return err
	}
	*p = q
	return nil
}

func (p PublicKey) check() error {
	if len(p.Ed25519) != ed25519.PublicKeySize {
		return errors.New("sign: ed25519 public key must be 32 bytes")
	}
	if len(p.MLDSA65) != mldsa65.PublicKeySize {
		return fmt.Errorf("sign: ml-dsa-65 public key must be %d bytes", mldsa65.PublicKeySize)
	}
	return nil
}

// GenerateSeed returns SeedSize random bytes.
func GenerateSeed() ([]byte, error) {
	s := make([]byte, SeedSize)
	if _, err := rand.Read(s); err != nil {
		return nil, err
	}
	return s, nil
}

func derive(ikm []byte, label string) ([]byte, error) {
	return hkdf.Key(sha256.New, ikm, nil, label, 32)
}

// NewKeyFromSeed derives the hybrid key of a 32-byte seed:
// Ed25519 from HKDF-SHA256(seed, "pqvolt/sign/ed25519/v1") and ML-DSA-65 from
// HKDF-SHA256(seed, "pqvolt/sign/ml-dsa-65/v1") (salt nil, 32 bytes each).
func NewKeyFromSeed(seed []byte) (*PrivateKey, error) {
	if len(seed) != SeedSize {
		return nil, errors.New("sign: seed must be 32 bytes")
	}
	edSeed, err := derive(seed, labelEd25519)
	if err != nil {
		return nil, err
	}
	defer clear(edSeed)
	mlSeed, err := derive(seed, labelMLDSA65)
	if err != nil {
		return nil, err
	}
	defer clear(mlSeed)
	ed := ed25519.NewKeyFromSeed(edSeed)
	mlPub, ml := mldsa65.NewKeyFromSeed((*[mldsa65.SeedSize]byte)(mlSeed))
	return &PrivateKey{
		ed: ed,
		ml: ml,
		pub: PublicKey{
			Ed25519: bytes.Clone(ed.Public().(ed25519.PublicKey)),
			MLDSA65: mlPub.Bytes(),
		},
	}, nil
}

// Public returns a copy of the public key.
func (k *PrivateKey) Public() PublicKey {
	return PublicKey{Ed25519: bytes.Clone(k.pub.Ed25519), MLDSA65: bytes.Clone(k.pub.MLDSA65)}
}

// Sign signs msg with both algorithms. ML-DSA-65 uses the deterministic
// FIPS 204 variant with context MLDSAContext, so equal inputs give equal bytes.
func (k *PrivateKey) Sign(msg []byte) (Signature, error) {
	if k == nil {
		return Signature{}, errors.New("sign: key wiped")
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.ed == nil || k.ml == nil {
		return Signature{}, errors.New("sign: key wiped")
	}
	ml := make([]byte, mldsaSigSize)
	if err := mldsa65.SignTo(k.ml, msg, []byte(MLDSAContext), false, ml); err != nil {
		return Signature{}, fmt.Errorf("sign: ml-dsa-65: %w", err)
	}
	return Signature{Ed25519: ed25519.Sign(k.ed, msg), MLDSA65: ml}, nil
}

// Wipe clears the private key material (best effort). Sign fails afterwards.
func (k *PrivateKey) Wipe() {
	if k == nil {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	clear(k.ed)
	k.ed = nil
	if k.ml != nil {
		*k.ml = mldsa65.PrivateKey{}
		k.ml = nil
	}
}

// Verify checks a hybrid signature: both halves must have the right length and
// both must verify. Every failure wraps ErrBadSignature.
func Verify(pub PublicKey, msg []byte, sig Signature) error {
	if pub.check() != nil || len(sig.Ed25519) != ed25519SigSize || len(sig.MLDSA65) != mldsaSigSize {
		return errMalformed
	}
	var mlPub mldsa65.PublicKey
	if err := mlPub.UnmarshalBinary(pub.MLDSA65); err != nil {
		return errMalformed
	}
	edOK := ed25519.Verify(ed25519.PublicKey(pub.Ed25519), msg, sig.Ed25519)
	mlOK := mldsa65.Verify(&mlPub, msg, []byte(MLDSAContext), sig.MLDSA65)
	switch {
	case !edOK:
		return errEdBad
	case !mlOK:
		return errMLBad
	}
	return nil
}

// lp16 appends a uint16 big-endian length and b; ok=false if b is too long.
func lp16(dst, b []byte) ([]byte, bool) {
	if len(b) > 0xffff {
		return dst, false
	}
	dst = append(dst, byte(len(b)>>8), byte(len(b)))
	return append(dst, b...), true
}

// digest is SHA-256(label || lp16(ed25519) || lp16(mldsa65)); ok=false for a
// public key with wrong lengths.
func (p PublicKey) digest(label string) ([32]byte, bool) {
	if p.check() != nil {
		return [32]byte{}, false
	}
	b := []byte(label)
	b, _ = lp16(b, p.Ed25519)
	b, _ = lp16(b, p.MLDSA65)
	return sha256.Sum256(b), true
}

// Fingerprint is "SHA256:" + base64(SHA-256("pqvolt/sign-pub/v1" ||
// lp16(ed25519) || lp16(mldsa65))). It is "" for a malformed public key.
func (p PublicKey) Fingerprint() string {
	h, ok := p.digest(labelFingerprint)
	if !ok {
		return ""
	}
	return "SHA256:" + base64.StdEncoding.EncodeToString(h[:])
}

// Equal reports whether both halves are equal.
func (p PublicKey) Equal(q PublicKey) bool {
	return bytes.Equal(p.Ed25519, q.Ed25519) && bytes.Equal(p.MLDSA65, q.MLDSA65)
}
