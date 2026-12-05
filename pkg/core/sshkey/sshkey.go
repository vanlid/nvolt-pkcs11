// Package sshkey turns an existing SSH private key into a pqvolt machine
// classical key (rc2 item 20C, `machine init --privkey`). Pure Go: it
// parses OpenSSH (openssh-key-v1) and legacy PEM (PKCS#1, SEC1, PKCS#8)
// private keys, passphrase-protected ones included, and converts them:
//
//	ssh-ed25519                      -> X25519 (age-style conversion)
//	ssh-rsa (2048..8192 bits)        -> RSA (rsa-oaep-sha256)
//	ecdsa-sha2-nistp256/384/521      -> ECDH P-256/P-384/P-521
//	sk-ssh-ed25519@openssh.com,
//	sk-ecdsa-sha2-nistp256@openssh.com -> refused (FIDO2, sign-only)
//	ssh-dss, anything else           -> refused
//
// The library never prompts, prints or writes anything: the caller supplies
// the key bytes and a passphrase callback, and keeps the private key where it
// is (referenced by path). The returned Key holds the private key in memory
// only.
package sshkey

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"filippo.io/edwards25519"
	"golang.org/x/crypto/ssh"

	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/keytype"
)

// SSH key type names.
const (
	TypeEd25519   = "ssh-ed25519"
	TypeRSA       = "ssh-rsa"
	TypeECDSA256  = "ecdsa-sha2-nistp256"
	TypeECDSA384  = "ecdsa-sha2-nistp384"
	TypeECDSA521  = "ecdsa-sha2-nistp521"
	TypeSKEd25519 = "sk-ssh-ed25519@openssh.com"
	TypeSKECDSA   = "sk-ecdsa-sha2-nistp256@openssh.com"
	TypeDSA       = "ssh-dss"
)

// FIDOReason is the refusal reason for FIDO2 (sk-*) SSH keys.
const FIDOReason = "FIDO2 security keys are sign-only (no key agreement or decryption); use the fido2 sealer instead"

// Key is an imported SSH key converted to a pqvolt classical key.
type Key struct {
	SSHType   string              // e.g. "ssh-ed25519"
	KeyType   string              // machine key type: keytype.RSA, P256, P384, P521 or X25519
	Bits      int                 // RSA modulus size; curve size for EC/X25519
	SPKI      []byte              // PKIX DER of the (converted) public key, for machines/<id>.json
	Classical hybrid.ClassicalKey // in-memory private key

	priv any // *rsa.PrivateKey or *ecdh.PrivateKey (P-256/384/521, X25519)
}

// UnsupportedError reports an SSH key type pqvolt cannot use.
type UnsupportedError struct {
	SSHType string // as found in the file ("" if unknown)
	Reason  string
}

func (e *UnsupportedError) Error() string {
	if e.SSHType == "" {
		return "ssh key not supported: " + e.Reason
	}
	return fmt.Sprintf("ssh key type %s not supported: %s", e.SSHType, e.Reason)
}

// ErrPassphraseRequired is returned when the key is encrypted and no
// passphrase callback was given.
var ErrPassphraseRequired = errors.New("ssh key is passphrase-protected")

// ErrWrongPassphrase is returned when the passphrase does not decrypt the key.
var ErrWrongPassphrase = errors.New("wrong passphrase for ssh key")

// PassphraseFunc returns the passphrase of an encrypted key. It is only called
// for encrypted keys; the returned slice is cleared after use.
type PassphraseFunc func() ([]byte, error)

// PeekType returns the SSH key type of a private key file without decrypting
// it: the public key type of an openssh-key-v1 file (stored in clear), or the
// PEM-derived type of a legacy key ("ssh-rsa" for RSA PRIVATE KEY, "ecdsa" for
// EC PRIVATE KEY, "pkcs8" for PRIVATE KEY).
func PeekType(data []byte) (string, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return "", errors.New("no PEM private key found")
	}
	switch block.Type {
	case "OPENSSH PRIVATE KEY":
		return openSSHPublicType(block.Bytes)
	case "RSA PRIVATE KEY":
		return TypeRSA, nil
	case "EC PRIVATE KEY":
		return "ecdsa", nil
	case "PRIVATE KEY", "ENCRYPTED PRIVATE KEY":
		return "pkcs8", nil
	case "DSA PRIVATE KEY":
		return TypeDSA, nil
	}
	return "", fmt.Errorf("unsupported PEM block %q", block.Type)
}

const opensshMagic = "openssh-key-v1\x00"

// openSSHPublicType reads the key type of the clear public key blob of an
// openssh-key-v1 container.
func openSSHPublicType(b []byte) (string, error) {
	if len(b) < len(opensshMagic) || string(b[:len(opensshMagic)]) != opensshMagic {
		return "", errors.New("not an openssh-key-v1 private key")
	}
	r := b[len(opensshMagic):]
	next := func() ([]byte, bool) {
		if len(r) < 4 {
			return nil, false
		}
		n := binary.BigEndian.Uint32(r)
		if uint64(n) > uint64(len(r)-4) {
			return nil, false
		}
		s := r[4 : 4+n]
		r = r[4+n:]
		return s, true
	}
	for i := 0; i < 3; i++ { // ciphername, kdfname, kdfoptions
		if _, ok := next(); !ok {
			return "", errors.New("truncated openssh-key-v1 private key")
		}
	}
	if len(r) < 4 {
		return "", errors.New("truncated openssh-key-v1 private key")
	}
	if n := binary.BigEndian.Uint32(r); n != 1 {
		return "", fmt.Errorf("openssh-key-v1 file with %d keys (want 1)", n)
	}
	r = r[4:]
	pub, ok := next()
	if !ok {
		return "", errors.New("truncated openssh-key-v1 private key")
	}
	r = pub
	kt, ok := next()
	if !ok || len(kt) == 0 {
		return "", errors.New("malformed openssh-key-v1 public key")
	}
	return string(kt), nil
}

// refuseType returns an UnsupportedError for SSH types known to be unusable
// before anything is decrypted.
func refuseType(t string) error {
	switch t {
	case TypeEd25519, TypeRSA, TypeECDSA256, TypeECDSA384, TypeECDSA521, "ecdsa", "pkcs8":
		return nil
	case TypeSKEd25519, TypeSKECDSA:
		return &UnsupportedError{t, FIDOReason}
	case TypeDSA:
		return &UnsupportedError{t, "DSA keys are obsolete and cannot do key agreement; use an ed25519, RSA (2048+) or ECDSA key"}
	}
	return &UnsupportedError{t, "unknown SSH key type; supported: ssh-ed25519, ssh-rsa (2048-8192 bits), ecdsa-sha2-nistp256/384/521"}
}

// Parse decodes an SSH private key file and converts it. pass is called only
// for an encrypted key (nil: ErrPassphraseRequired).
func Parse(data []byte, pass PassphraseFunc) (*Key, error) {
	t, err := PeekType(data)
	if err != nil {
		return nil, err
	}
	if err := refuseType(t); err != nil {
		return nil, err
	}
	raw, err := ssh.ParseRawPrivateKey(data)
	var missing *ssh.PassphraseMissingError
	if errors.As(err, &missing) {
		if pass == nil {
			return nil, ErrPassphraseRequired
		}
		pw, perr := pass()
		if perr != nil {
			return nil, perr
		}
		if len(pw) == 0 {
			// An empty passphrase (just Enter) never decrypts an encrypted
			// key; bcrypt_pbkdf would reject it with a raw error.
			return nil, ErrWrongPassphrase
		}
		raw, err = ssh.ParseRawPrivateKeyWithPassphrase(data, pw)
		clear(pw)
		if errors.Is(err, x509.IncorrectPasswordError) || isEmptyPasswordErr(err) {
			return nil, ErrWrongPassphrase
		}
	}
	if err != nil {
		return nil, fmt.Errorf("parse ssh private key: %w", err)
	}
	k, err := convert(raw)
	if err != nil {
		return nil, err
	}
	if t != "ecdsa" && t != "pkcs8" && k.SSHType != t {
		return nil, fmt.Errorf("ssh key type mismatch: file says %s, private key is %s", t, k.SSHType)
	}
	return k, nil
}

// isEmptyPasswordErr reports x/crypto's bcrypt_pbkdf "empty password" error,
// which has no typed form (defensive; Parse already short-circuits an empty
// passphrase).
func isEmptyPasswordErr(err error) bool {
	return err != nil && strings.Contains(err.Error(), "empty password")
}

func convert(raw any) (*Key, error) {
	switch p := raw.(type) {
	case *rsa.PrivateKey:
		n := p.N.BitLen()
		if n < keytype.MinRSABits || n > keytype.MaxRSABits {
			return nil, &UnsupportedError{TypeRSA, fmt.Sprintf("RSA-%d not supported (need %d..%d bits)", n, keytype.MinRSABits, keytype.MaxRSABits)}
		}
		der, err := x509.MarshalPKIXPublicKey(&p.PublicKey)
		if err != nil {
			return nil, err
		}
		p.Precompute()
		return &Key{SSHType: TypeRSA, KeyType: keytype.RSA, Bits: n, SPKI: der, Classical: hybrid.NewSoftwareRSAKey(p), priv: p}, nil
	case *ecdsa.PrivateKey:
		ek, err := p.ECDH()
		if err != nil {
			return nil, &UnsupportedError{"ecdsa", err.Error()}
		}
		var st, kt string
		var bits int
		switch ek.Curve() {
		case ecdh.P256():
			st, kt, bits = TypeECDSA256, keytype.P256, 256
		case ecdh.P384():
			st, kt, bits = TypeECDSA384, keytype.P384, 384
		case ecdh.P521():
			st, kt, bits = TypeECDSA521, keytype.P521, 521
		default:
			return nil, &UnsupportedError{"ecdsa", "unsupported curve"}
		}
		der, err := x509.MarshalPKIXPublicKey(ek.PublicKey())
		if err != nil {
			return nil, err
		}
		ck, err := hybrid.NewSoftwareECKey(kt, ek.Bytes())
		if err != nil {
			return nil, err
		}
		return &Key{SSHType: st, KeyType: kt, Bits: bits, SPKI: der, Classical: ck, priv: ek}, nil
	case *ed25519.PrivateKey:
		return convertEd25519(*p)
	case ed25519.PrivateKey:
		return convertEd25519(p)
	}
	return nil, &UnsupportedError{"", fmt.Sprintf("unsupported private key %T", raw)}
}

func convertEd25519(p ed25519.PrivateKey) (*Key, error) {
	if len(p) != ed25519.PrivateKeySize {
		return nil, errors.New("bad ed25519 private key")
	}
	scalar := Ed25519PrivateToX25519(p)
	defer clear(scalar)
	xk, err := ecdh.X25519().NewPrivateKey(scalar)
	if err != nil {
		return nil, err
	}
	// The public key via the birational map must match the converted private
	// key (catches a corrupt file whose public half does not match its seed).
	mapped, err := Ed25519PublicToX25519(p.Public().(ed25519.PublicKey))
	if err != nil {
		return nil, err
	}
	if string(mapped) != string(xk.PublicKey().Bytes()) {
		return nil, errors.New("ed25519 key: public key does not match private key")
	}
	der, err := x509.MarshalPKIXPublicKey(xk.PublicKey())
	if err != nil {
		return nil, err
	}
	ck, err := hybrid.NewSoftwareECKey(keytype.X25519, xk.Bytes())
	if err != nil {
		return nil, err
	}
	return &Key{SSHType: TypeEd25519, KeyType: keytype.X25519, Bits: 256, SPKI: der, Classical: ck, priv: xk}, nil
}

// Ed25519PrivateToX25519 returns the X25519 private key of an Ed25519 key, as
// age (agessh) and libsodium do: the first 32 bytes of SHA-512(seed), clamped.
func Ed25519PrivateToX25519(p ed25519.PrivateKey) []byte {
	h := sha512.Sum512(p.Seed())
	out := make([]byte, 32)
	copy(out, h[:32])
	clear(h[:])
	out[0] &= 248
	out[31] &= 127
	out[31] |= 64
	return out
}

// Ed25519PublicToX25519 maps an Ed25519 public key to its X25519 public key
// with the birational map u = (1 + y) / (1 - y) (RFC 7748 section 4.1). The
// point is decoded and validated first.
func Ed25519PublicToX25519(pub ed25519.PublicKey) ([]byte, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("bad ed25519 public key length")
	}
	pt, err := new(edwards25519.Point).SetBytes(pub)
	if err != nil {
		return nil, fmt.Errorf("bad ed25519 public key: %w", err)
	}
	return pt.BytesMontgomery(), nil
}
