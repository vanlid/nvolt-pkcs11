// Package hybrid implements the v2 "hybrid-v1" key wrap: a classical KEM
// (RSA-OAEP-SHA256, P-256 ECDH or P-384 ECDH) combined with ML-KEM-768. Pure crypto, no I/O.
package hybrid

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/iluxav/nvolt/pkg/core/keytype"
)

const (
	AlgRSA   = "rsa-oaep-sha256"
	AlgP256  = "p256-ecdh"
	AlgP384  = "p384-ecdh"
	AlgMLKEM = "ml-kem-768"

	infoPrefix = "nvolt/wrap/v2"
)

// Context binds a wrap to its machine, project and environment.
type Context struct{ MachineID, Project, Environment string }

// Recipient is the public side of a hybrid key.
type Recipient struct {
	KeyType      string // "rsa" | "p256" | "p384"
	ClassicalPub []byte // PKIX DER
	PQPub        []byte // ML-KEM-768 encapsulation key
}

// Sealed is a hybrid-wrapped master key.
type Sealed struct {
	ClassicalAlg string
	ClassicalCT  []byte
	PQAlg        string
	PQCT         []byte
	Nonce        []byte
	Ciphertext   []byte
}

// ClassicalKey recovers the classical shared secret from the classical ciphertext.
type ClassicalKey interface {
	KeyType() string
	Recover(classicalCT []byte) ([]byte, error)
}

// PQKey decapsulates an ML-KEM-768 ciphertext.
type PQKey interface {
	Decapsulate(ct []byte) ([]byte, error)
}

func algForKeyType(kt string) (string, error) {
	switch kt {
	case "rsa":
		return AlgRSA, nil
	case "p256":
		return AlgP256, nil
	case "p384":
		return AlgP384, nil
	}
	return "", fmt.Errorf("hybrid: unknown key type %q", kt)
}

// shareSizeForAlg is the classical share length per classical alg: RSA's
// random share and the P-256 ECDH x-coordinate are 32 bytes, the P-384 ECDH
// x-coordinate is 48 bytes. Unknown algs return 0.
func shareSizeForAlg(alg string) int {
	switch alg {
	case AlgRSA, AlgP256:
		return 32
	case AlgP384:
		return 48
	}
	return 0
}

// ecCurve returns the ECDH curve and its display name for an EC key type.
func ecCurve(kt string) (ecdh.Curve, string) {
	if kt == "p384" {
		return ecdh.P384(), "P-384"
	}
	return ecdh.P256(), "P-256"
}

func buildInfo(ctx Context, classicalCT, pqCT []byte) ([]byte, error) {
	info := []byte(infoPrefix)
	for _, f := range [][]byte{[]byte(ctx.MachineID), []byte(ctx.Project), []byte(ctx.Environment), classicalCT, pqCT} {
		if len(f) > 0xffff {
			return nil, errors.New("hybrid: context field too long")
		}
		info = append(info, byte(len(f)>>8), byte(len(f)))
		info = append(info, f...)
	}
	return info, nil
}

// MasterKeySize is the only master key length Wrap accepts (AES-256).
const MasterKeySize = 32

func newGCM(c, ss, info []byte) (cipher.AEAD, error) {
	ikm := append(append([]byte{}, c...), ss...)
	kek, err := hkdf.Key(sha256.New, ikm, nil, string(info), 32)
	clear(ikm)
	if err != nil {
		return nil, err
	}
	blk, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

// Wrap seals masterKey (MasterKeySize bytes) to the recipient, bound to ctx.
func Wrap(r Recipient, ctx Context, masterKey []byte) (*Sealed, error) {
	if len(masterKey) != MasterKeySize {
		return nil, fmt.Errorf("hybrid: master key must be %d bytes, got %d", MasterKeySize, len(masterKey))
	}
	alg, err := algForKeyType(r.KeyType)
	if err != nil {
		return nil, err
	}
	var c, classicalCT []byte
	defer func() { clear(c) }() // best effort
	switch r.KeyType {
	case "rsa":
		pub, err := x509.ParsePKIXPublicKey(r.ClassicalPub)
		if err != nil {
			return nil, fmt.Errorf("hybrid: parse rsa public key: %w", err)
		}
		rpub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return nil, errors.New("hybrid: classical public key is not RSA")
		}
		if n := rpub.N.BitLen(); n < keytype.MinRSABits || n > keytype.MaxRSABits {
			return nil, fmt.Errorf("hybrid: RSA-%d key not supported (need at least %d and at most %d bits)", n, keytype.MinRSABits, keytype.MaxRSABits)
		}
		c = make([]byte, 32)
		if _, err := rand.Read(c); err != nil {
			return nil, err
		}
		classicalCT, err = rsa.EncryptOAEP(sha256.New(), rand.Reader, rpub, c, nil)
		if err != nil {
			return nil, fmt.Errorf("hybrid: rsa encrypt: %w", err)
		}
	case "p256", "p384":
		curve, name := ecCurve(r.KeyType)
		pub, err := x509.ParsePKIXPublicKey(r.ClassicalPub)
		if err != nil {
			return nil, fmt.Errorf("hybrid: parse %s public key: %w", r.KeyType, err)
		}
		var epub *ecdh.PublicKey
		switch p := pub.(type) {
		case *ecdsa.PublicKey:
			epub, err = p.ECDH()
			if err != nil {
				return nil, fmt.Errorf("hybrid: %s public key: %w", r.KeyType, err)
			}
		case *ecdh.PublicKey:
			epub = p
		default:
			return nil, fmt.Errorf("hybrid: classical public key is not %s ECDH", name)
		}
		if epub.Curve() != curve {
			return nil, fmt.Errorf("hybrid: classical public key is not on %s", name)
		}
		eph, err := curve.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		c, err = eph.ECDH(epub)
		if err != nil {
			return nil, fmt.Errorf("hybrid: ecdh: %w", err)
		}
		classicalCT = eph.PublicKey().Bytes()
	}
	ek, err := mlkem.NewEncapsulationKey768(r.PQPub)
	if err != nil {
		return nil, fmt.Errorf("hybrid: parse ml-kem key: %w", err)
	}
	ss, pqCT := ek.Encapsulate()
	defer clear(ss)
	info, err := buildInfo(ctx, classicalCT, pqCT)
	if err != nil {
		return nil, err
	}
	aead, err := newGCM(c, ss, info)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return &Sealed{
		ClassicalAlg: alg, ClassicalCT: classicalCT,
		PQAlg: AlgMLKEM, PQCT: pqCT,
		Nonce: nonce, Ciphertext: aead.Seal(nil, nonce, masterKey, info),
	}, nil
}

// Unwrap recovers the master key. Algorithm fields are validated before use.
func Unwrap(s *Sealed, ctx Context, ck ClassicalKey, pq PQKey) ([]byte, error) {
	if s == nil {
		return nil, errors.New("hybrid: nil sealed wrap")
	}
	if ck == nil || pq == nil {
		return nil, errors.New("hybrid: missing key")
	}
	want, err := algForKeyType(ck.KeyType())
	if err != nil {
		return nil, err
	}
	shareSize := shareSizeForAlg(s.ClassicalAlg)
	if shareSize == 0 {
		return nil, fmt.Errorf("hybrid: unknown classical alg %q", s.ClassicalAlg)
	}
	if s.ClassicalAlg != want {
		return nil, fmt.Errorf("hybrid: classical alg %q does not match key type %q", s.ClassicalAlg, ck.KeyType())
	}
	if s.PQAlg != AlgMLKEM {
		return nil, fmt.Errorf("hybrid: unknown pq alg %q", s.PQAlg)
	}
	c, err := ck.Recover(s.ClassicalCT)
	if err != nil {
		return nil, fmt.Errorf("hybrid: classical recover: %w", err)
	}
	defer clear(c) // best effort
	if len(c) != shareSize {
		return nil, fmt.Errorf("hybrid: classical share must be %d bytes, got %d", shareSize, len(c))
	}
	ss, err := pq.Decapsulate(s.PQCT)
	if err != nil {
		return nil, fmt.Errorf("hybrid: pq decapsulate: %w", err)
	}
	defer clear(ss)
	info, err := buildInfo(ctx, s.ClassicalCT, s.PQCT)
	if err != nil {
		return nil, err
	}
	aead, err := newGCM(c, ss, info)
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

type rsaKey struct{ priv *rsa.PrivateKey }

func (rsaKey) KeyType() string { return "rsa" }
func (k rsaKey) Recover(ct []byte) ([]byte, error) {
	return rsa.DecryptOAEP(sha256.New(), nil, k.priv, ct, nil)
}

// NewSoftwareRSAKey wraps an in-memory RSA private key.
func NewSoftwareRSAKey(priv *rsa.PrivateKey) ClassicalKey { return rsaKey{priv} }

type p256Key struct{ priv *ecdh.PrivateKey }

func (p256Key) KeyType() string { return "p256" }
func (k p256Key) Recover(ct []byte) ([]byte, error) {
	peer, err := ecdh.P256().NewPublicKey(ct)
	if err != nil {
		return nil, err
	}
	return k.priv.ECDH(peer)
}

// NewSoftwareP256Key wraps an in-memory P-256 ECDH private key.
func NewSoftwareP256Key(priv *ecdh.PrivateKey) ClassicalKey { return p256Key{priv} }

type p384Key struct{ priv *ecdh.PrivateKey }

func (p384Key) KeyType() string { return "p384" }
func (k p384Key) Recover(ct []byte) ([]byte, error) {
	peer, err := ecdh.P384().NewPublicKey(ct)
	if err != nil {
		return nil, err
	}
	return k.priv.ECDH(peer)
}

// NewSoftwareP384Key wraps an in-memory P-384 ECDH private key. Its wraps use
// AlgP384: classical_ct is the ephemeral uncompressed P-384 point (97 bytes)
// and the classical share c is the 48-byte ECDH x-coordinate, fed into the
// same HKDF combiner as RSA and P-256.
func NewSoftwareP384Key(priv *ecdh.PrivateKey) ClassicalKey { return p384Key{priv} }

type mlkemKey struct{ dk *mlkem.DecapsulationKey768 }

func (k mlkemKey) Decapsulate(ct []byte) ([]byte, error) { return k.dk.Decapsulate(ct) }

// NewMLKEMKeyFromSeed derives an ML-KEM-768 key from a 64-byte seed and returns
// it with its encapsulation key bytes.
func NewMLKEMKeyFromSeed(seed []byte) (PQKey, []byte, error) {
	dk, err := mlkem.NewDecapsulationKey768(seed)
	if err != nil {
		return nil, nil, fmt.Errorf("hybrid: ml-kem seed: %w", err)
	}
	return mlkemKey{dk}, dk.EncapsulationKey().Bytes(), nil
}

// GenerateMLKEMSeed returns a fresh 64-byte ML-KEM-768 seed.
func GenerateMLKEMSeed() ([]byte, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	return dk.Bytes(), nil
}

// Fingerprint is "SHA256:" + base64(sha256(der)).
func Fingerprint(der []byte) string {
	h := sha256.Sum256(der)
	return "SHA256:" + base64.StdEncoding.EncodeToString(h[:])
}
