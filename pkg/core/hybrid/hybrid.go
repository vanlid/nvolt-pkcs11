// Package hybrid implements the v2 "hybrid-v1" key wrap: a classical KEM
// (RSA-OAEP-SHA256, P-256/P-384/P-521 ECDH or X25519) combined with
// ML-KEM-768. Pure crypto, no I/O.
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
	AlgRSA    = "rsa-oaep-sha256"
	AlgP256   = "p256-ecdh"
	AlgP384   = "p384-ecdh"
	AlgP521   = "p521-ecdh"
	AlgX25519 = "x25519"
	AlgMLKEM  = "ml-kem-768"

	infoPrefix = "nvolt/wrap/v2"
)

// Context binds a wrap to its machine, project and environment.
type Context struct{ MachineID, Project, Environment string }

// Recipient is the public side of a hybrid key.
type Recipient struct {
	KeyType      string // "rsa" | "p256" | "p384" | "p521" | "x25519"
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

// scheme describes one classical scheme of hybrid-v1. For every scheme the
// classical share c feeds the same combiner: KEK = HKDF-SHA256(ikm = c||ss,
// salt = nil, info = buildInfo(ctx, classical_ct, pq_ct)), see buildInfo.
type scheme struct {
	alg       string
	shareSize int        // len(c)
	curve     ecdh.Curve // nil for RSA
	curveName string
	ctSize    int // classical_ct length for EC schemes (0: RSA, modulus length)
}

var schemes = map[string]scheme{
	"rsa":    {alg: AlgRSA, shareSize: 32},
	"p256":   {alg: AlgP256, shareSize: 32, curve: ecdh.P256(), curveName: "P-256", ctSize: 65},
	"p384":   {alg: AlgP384, shareSize: 48, curve: ecdh.P384(), curveName: "P-384", ctSize: 97},
	"p521":   {alg: AlgP521, shareSize: 66, curve: ecdh.P521(), curveName: "P-521", ctSize: 133},
	"x25519": {alg: AlgX25519, shareSize: 32, curve: ecdh.X25519(), curveName: "X25519", ctSize: 32},
}

func algForKeyType(kt string) (string, error) {
	if sc, ok := schemes[kt]; ok {
		return sc.alg, nil
	}
	return "", fmt.Errorf("hybrid: unknown key type %q", kt)
}

// schemeForAlg returns the scheme of a classical alg (ok=false if unknown).
func schemeForAlg(alg string) (scheme, bool) {
	for _, sc := range schemes {
		if sc.alg == alg {
			return sc, true
		}
	}
	return scheme{}, false
}

// buildInfo is prefix || lp16(machine ID) || lp16(project) ||
// lp16(environment) || lp16(classical_ct) || lp16(pq_ct). It is both the HKDF
// info and the AES-GCM AAD. Master-key wraps use infoPrefix; other secrets
// wrapped with the same combiner use their own prefix (signingseed.go).
func buildInfo(prefix string, ctx Context, classicalCT, pqCT []byte) ([]byte, error) {
	info := []byte(prefix)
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

// encapClassical runs the classical half for r: it returns the alg, the
// share c and the classical ciphertext (RSA-OAEP of a random c, or the
// ephemeral ECDH/X25519 public key).
func encapClassical(r Recipient) (alg string, c, classicalCT []byte, err error) {
	alg, err = algForKeyType(r.KeyType)
	if err != nil {
		return "", nil, nil, err
	}
	switch r.KeyType {
	case "rsa":
		pub, err := x509.ParsePKIXPublicKey(r.ClassicalPub)
		if err != nil {
			return "", nil, nil, fmt.Errorf("hybrid: parse rsa public key: %w", err)
		}
		rpub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return "", nil, nil, errors.New("hybrid: classical public key is not RSA")
		}
		if n := rpub.N.BitLen(); n < keytype.MinRSABits || n > keytype.MaxRSABits {
			return "", nil, nil, fmt.Errorf("hybrid: RSA-%d key not supported (need at least %d and at most %d bits)", n, keytype.MinRSABits, keytype.MaxRSABits)
		}
		c = make([]byte, 32)
		if _, err := rand.Read(c); err != nil {
			return "", nil, nil, err
		}
		classicalCT, err = rsa.EncryptOAEP(sha256.New(), rand.Reader, rpub, c, nil)
		if err != nil {
			return "", nil, nil, fmt.Errorf("hybrid: rsa encrypt: %w", err)
		}
	default: // EC / X25519
		sc := schemes[r.KeyType]
		curve, name := sc.curve, sc.curveName
		pub, err := x509.ParsePKIXPublicKey(r.ClassicalPub)
		if err != nil {
			return "", nil, nil, fmt.Errorf("hybrid: parse %s public key: %w", r.KeyType, err)
		}
		var epub *ecdh.PublicKey
		switch p := pub.(type) {
		case *ecdsa.PublicKey:
			epub, err = p.ECDH()
			if err != nil {
				return "", nil, nil, fmt.Errorf("hybrid: %s public key: %w", r.KeyType, err)
			}
		case *ecdh.PublicKey:
			epub = p
		default:
			return "", nil, nil, fmt.Errorf("hybrid: classical public key is not %s ECDH", name)
		}
		if epub.Curve() != curve {
			return "", nil, nil, fmt.Errorf("hybrid: classical public key is not on %s", name)
		}
		eph, err := curve.GenerateKey(rand.Reader)
		if err != nil {
			return "", nil, nil, err
		}
		c, err = eph.ECDH(epub) // X25519: crypto/ecdh rejects an all-zero (low-order) result
		if err != nil {
			return "", nil, nil, fmt.Errorf("hybrid: ecdh: %w", err)
		}
		classicalCT = eph.PublicKey().Bytes()
	}
	return alg, c, classicalCT, nil
}

// Wrap seals masterKey (MasterKeySize bytes) to the recipient, bound to ctx.
func Wrap(r Recipient, ctx Context, masterKey []byte) (*Sealed, error) {
	if len(masterKey) != MasterKeySize {
		return nil, fmt.Errorf("hybrid: master key must be %d bytes, got %d", MasterKeySize, len(masterKey))
	}
	return wrapWith(infoPrefix, r, ctx, masterKey)
}

// wrapWith seals secret with the hybrid-v1 combiner under the given info prefix.
func wrapWith(prefix string, r Recipient, ctx Context, secret []byte) (*Sealed, error) {
	alg, c, classicalCT, err := encapClassical(r)
	if err != nil {
		return nil, err
	}
	defer clear(c) // best effort
	ek, err := mlkem.NewEncapsulationKey768(r.PQPub)
	if err != nil {
		return nil, fmt.Errorf("hybrid: parse ml-kem key: %w", err)
	}
	ss, pqCT := ek.Encapsulate()
	defer clear(ss)
	info, err := buildInfo(prefix, ctx, classicalCT, pqCT)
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
		Nonce: nonce, Ciphertext: aead.Seal(nil, nonce, secret, info),
	}, nil
}

// recoverClassical validates the classical alg against ck and returns the
// share c with its per-alg length checked.
func recoverClassical(s *Sealed, ck ClassicalKey) ([]byte, error) {
	want, err := algForKeyType(ck.KeyType())
	if err != nil {
		return nil, err
	}
	sc, known := schemeForAlg(s.ClassicalAlg)
	shareSize := sc.shareSize
	if !known {
		return nil, fmt.Errorf("hybrid: unknown classical alg %q", s.ClassicalAlg)
	}
	if s.ClassicalAlg != want {
		return nil, fmt.Errorf("hybrid: classical alg %q does not match key type %q", s.ClassicalAlg, ck.KeyType())
	}
	c, err := ck.Recover(s.ClassicalCT)
	if err != nil {
		return nil, fmt.Errorf("hybrid: classical recover: %w", err)
	}
	if len(c) != shareSize {
		clear(c)
		return nil, fmt.Errorf("hybrid: classical share must be %d bytes, got %d", shareSize, len(c))
	}
	return c, nil
}

// Unwrap recovers the master key. Algorithm fields are validated before use.
func Unwrap(s *Sealed, ctx Context, ck ClassicalKey, pq PQKey) ([]byte, error) {
	return unwrapWith(infoPrefix, s, ctx, ck, pq)
}

// unwrapWith opens a hybrid-v1 wrap made under the given info prefix.
func unwrapWith(prefix string, s *Sealed, ctx Context, ck ClassicalKey, pq PQKey) ([]byte, error) {
	if s == nil {
		return nil, errors.New("hybrid: nil sealed wrap")
	}
	if ck == nil || pq == nil {
		return nil, errors.New("hybrid: missing key")
	}
	if s.PQAlg == "" && len(s.PQCT) == 0 {
		return nil, errors.New("hybrid: wrap has no pq part (a classical-only wrap; open it with UnwrapClassical)")
	}
	if s.PQAlg != AlgMLKEM {
		return nil, fmt.Errorf("hybrid: unknown pq alg %q", s.PQAlg)
	}
	c, err := recoverClassical(s, ck)
	if err != nil {
		return nil, err
	}
	defer clear(c) // best effort
	ss, err := pq.Decapsulate(s.PQCT)
	if err != nil {
		return nil, fmt.Errorf("hybrid: pq decapsulate: %w", err)
	}
	defer clear(ss)
	info, err := buildInfo(prefix, ctx, s.ClassicalCT, s.PQCT)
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
		return nil, ErrAuthFailed
	}
	return mk, nil
}

// ErrAuthFailed: the keys opened the wrap's parts but the result does not
// authenticate (the wrap was not made for these keys, or was changed).
var ErrAuthFailed = errors.New("hybrid: authentication failed")

type rsaKey struct{ priv *rsa.PrivateKey }

func (rsaKey) KeyType() string { return "rsa" }
func (k rsaKey) Recover(ct []byte) ([]byte, error) {
	return rsa.DecryptOAEP(sha256.New(), nil, k.priv, ct, nil)
}

// NewSoftwareRSAKey wraps an in-memory RSA private key.
func NewSoftwareRSAKey(priv *rsa.PrivateKey) ClassicalKey { return rsaKey{priv} }

// ecKey is an in-memory ECDH private key (P-256/P-384/P-521/X25519).
type ecKey struct {
	kt   string
	priv *ecdh.PrivateKey
}

func (k ecKey) KeyType() string { return k.kt }
func (k ecKey) Recover(ct []byte) ([]byte, error) {
	curve := schemes[k.kt].curve
	if k.priv == nil || k.priv.Curve() != curve {
		return nil, fmt.Errorf("hybrid: %s key is not on %s", k.kt, schemes[k.kt].curveName)
	}
	if want := schemes[k.kt].ctSize; len(ct) != want {
		return nil, fmt.Errorf("hybrid: %s classical ct must be %d bytes, got %d", k.kt, want, len(ct))
	}
	peer, err := curve.NewPublicKey(ct)
	if err != nil {
		return nil, err
	}
	return k.priv.ECDH(peer)
}

// NewSoftwareECKey builds a software ECDH key from its raw private key bytes
// (crypto/ecdh encoding: big-endian scalar for P-256/384/521, 32 bytes for
// X25519) for key type "p256", "p384", "p521" or "x25519".
func NewSoftwareECKey(keyType string, priv []byte) (ClassicalKey, error) {
	sc, ok := schemes[keyType]
	if !ok || sc.curve == nil {
		return nil, fmt.Errorf("hybrid: %q is not an ECDH key type", keyType)
	}
	k, err := sc.curve.NewPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("hybrid: %s private key: %w", keyType, err)
	}
	return ecKey{keyType, k}, nil
}

// NewSoftwareP256Key wraps an in-memory P-256 ECDH private key.
func NewSoftwareP256Key(priv *ecdh.PrivateKey) ClassicalKey { return ecKey{"p256", priv} }

// NewSoftwareP384Key wraps an in-memory P-384 ECDH private key. Its wraps use
// AlgP384: classical_ct is the ephemeral uncompressed P-384 point (97 bytes)
// and the classical share c is the 48-byte ECDH x-coordinate, fed into the
// same HKDF combiner as RSA and P-256.
func NewSoftwareP384Key(priv *ecdh.PrivateKey) ClassicalKey { return ecKey{"p384", priv} }

// NewSoftwareP521Key wraps an in-memory P-521 ECDH private key (AlgP521:
// classical_ct = uncompressed point, 133 bytes; c = x-coordinate, 66 bytes).
func NewSoftwareP521Key(priv *ecdh.PrivateKey) ClassicalKey { return ecKey{"p521", priv} }

// NewSoftwareX25519Key wraps an in-memory X25519 private key (AlgX25519:
// classical_ct = ephemeral X25519 public key, 32 bytes; c = shared secret,
// 32 bytes).
func NewSoftwareX25519Key(priv *ecdh.PrivateKey) ClassicalKey { return ecKey{"x25519", priv} }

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
