//go:build pkcs11 || tpm_static

package keyprovider

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"

	nvcrypto "github.com/iluxav/nvolt/internal/crypto"
	"github.com/iluxav/nvolt/internal/pinentry"
	"github.com/iluxav/nvolt/internal/pkcs11"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/keytype"
	"github.com/iluxav/nvolt/pkg/types"
)

// errUnwrap is the SINGLE opaque error returned for every runtime unwrap
// failure. Distinguishing OAEP padding failures from other decrypt failures
// would hand an attacker a padding oracle (Task 3 security requirement), so all
// failure paths inside Decrypt collapse to this one value.
var errUnwrap = errors.New("pkcs11: unwrap failed")

// oaepModeNative/oaepModeRaw are the two OAEP unwrap modes selfTestOAEP can
// pin: "native" means the token itself performs OAEP-SHA256; "raw" means the
// token only does raw RSA and nvolt strips the OAEP padding in software.
const (
	oaepModeNative = "native"
	oaepModeRaw    = "raw"
)

// Enroll validates that a PKCS#11 token can serve as this machine's key backend
// and pins the OAEP unwrap mode it actually supports.
//
// It parses the RFC7512 pkcs11: URI for token/id, opens a session, logs in with
// the supplied PIN, and runs these checks — failing at enroll time rather than
// at first pull:
//  1. an RSA private key with the requested id exists on the token;
//  2. its public key reads back and is at least 2048 bits;
//  3. an OAEP-SHA256 self-test round-trips a freshly wrapped AES key, selecting
//     oaep_mode "native" (token performs OAEP-SHA256) or "raw" (token does raw
//     RSA and nvolt strips OAEP padding in software).
//
// On success it returns the KeySource to persist plus the card's public key.
func Enroll(module, uri, pinMode string, pin func() (string, error)) (types.KeySource, *rsa.PublicKey, error) {
	src, key, err := EnrollKey(module, uri, pinMode, pin)
	if err != nil {
		return types.KeySource{}, nil, err
	}
	if key.RSA == nil {
		return types.KeySource{}, nil, fmt.Errorf("the token key is %s, not RSA; this command needs an RSA key", keyTypeName(key.KeyType))
	}
	return src, key.RSA, nil
}

// TokenKey is the machine key EnrollKey found (and self-tested) on a token.
type TokenKey struct {
	KeyType string // keytype name: rsa, p256, p384, p521
	Bits    int
	Scheme  string         // hybrid classical alg (keytype.SchemeFor)
	SPKI    []byte         // SubjectPublicKeyInfo DER (the machine's public key)
	RSA     *rsa.PublicKey // RSA keys only
}

// EnrollKey validates the key at uri on a PKCS#11 token as this machine's
// key, whatever its type, and returns the KeySource to persist plus the key.
// It uses the key that is already there (never generates or changes one),
// picks the scheme from its type and refuses, with the reason, a type the
// hardware cannot use (capabilities.go: CheckKey with the module's
// mechanisms):
//   - RSA: the Enroll checks (>= 2048 bits) and the OAEP self-test that pins
//     oaep_mode native/raw;
//   - EC P-256/P-384/P-521: the private key must be hardware-protected
//     (CheckECKeyProtected: CKA_VALUE refused or empty), and an ECDH with an
//     ephemeral software key must give the same Z on both sides.
func EnrollKey(module, uri, pinMode string, pin func() (string, error)) (types.KeySource, *TokenKey, error) {
	token, id, err := parsePKCS11URI(uri)
	if err != nil {
		return types.KeySource{}, nil, err
	}

	m, err := pkcs11.Open(module)
	if err != nil {
		return types.KeySource{}, nil, err
	}
	defer func() { _ = m.Close() }()

	sess, err := m.OpenSession(token)
	if err != nil {
		return types.KeySource{}, nil, err
	}
	defer func() { _ = sess.Close() }()

	obtainPIN := func() (string, error) {
		p, err := pin()
		if err != nil {
			return "", fmt.Errorf("obtain PIN: %w", err)
		}
		return p, nil
	}
	setMigrationChooser(pinMode)
	if err := loginSession(sess, obtainPIN); err != nil {
		return types.KeySource{}, nil, err
	}

	// Classify the key at id. A key the listing cannot see (or an RSA key)
	// takes the RSA path, which keeps its long-standing errors ("no RSA
	// private key found ...").
	kt, bits := keytype.RSA, 0
	if ki, kerr := sess.KeyByID(token, id); kerr == nil {
		kt, bits = ki.KeyType, ki.Bits
	}
	hw := HardwareForModule(module, token)
	mechs, probed := sess.ProbeMechanisms()
	scheme, err := CheckKey(hw, kt, bits, &TokenMechs{Probed: probed, Info: mechs})
	if err != nil {
		return types.KeySource{}, nil, fmt.Errorf("the token key %x is %s, which pqvolt cannot use here: %w", id, (pkcs11.KeyInfo{KeyType: kt, Bits: bits}).Describe(), err)
	}

	src := types.KeySource{Source: sourcePKCS11, Module: module, URI: uri, PinMode: pinMode}
	if kt != keytype.RSA {
		key, err := enrollEC(sess, id, kt)
		if err != nil {
			return types.KeySource{}, nil, err
		}
		key.Scheme = scheme
		return src, key, nil
	}

	priv, err := sess.FindRSAPrivateKey(id)
	if err != nil {
		return types.KeySource{}, nil, err
	}

	pub, err := sess.RSAPublicKey(priv)
	if err != nil {
		return types.KeySource{}, nil, fmt.Errorf("read RSA public key from token: %w", err)
	}
	if pub.N.BitLen() < 2048 {
		return types.KeySource{}, nil, fmt.Errorf("token RSA key is %d bits; minimum 2048 required", pub.N.BitLen())
	}

	mode, err := selfTestOAEP(sess, priv, pub)
	if err != nil {
		return types.KeySource{}, nil, err
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return types.KeySource{}, nil, err
	}
	src.OAEPMode = mode
	return src, &TokenKey{KeyType: keytype.RSA, Bits: pub.N.BitLen(), Scheme: scheme, SPKI: der, RSA: pub}, nil
}

// enrollEC checks and self-tests the EC key with CKA_ID id.
func enrollEC(sess *pkcs11.Session, id []byte, kt string) (*TokenKey, error) {
	priv, err := sess.FindECPrivateKey(id)
	if err != nil {
		return nil, err
	}
	c, pt, der, err := sess.ECPublicKeyByID(id)
	if err != nil {
		return nil, fmt.Errorf("read EC public key from token: %w", err)
	}
	if c.KeyType != kt {
		return nil, fmt.Errorf("token EC key %x: curve %s does not match its listing (%s)", id, c.Name, kt)
	}
	if err := sess.CheckECKeyProtected(priv); err != nil {
		return nil, err
	}
	if err := selfTestECDH(sess, priv, c, pt); err != nil {
		return nil, err
	}
	return &TokenKey{KeyType: c.KeyType, Bits: c.Bits, SPKI: der}, nil
}

// selfTestECDH proves the token key works before it becomes the identity:
// an ECDH with an ephemeral software key must match on both sides.
func selfTestECDH(sess *pkcs11.Session, priv pkcs11.Object, c pkcs11.Curve, point []byte) error {
	pub, err := c.ECDH().NewPublicKey(point)
	if err != nil {
		return err
	}
	eph, err := c.ECDH().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	want, err := eph.ECDH(pub)
	if err != nil {
		return err
	}
	got, err := sess.ECDH(priv, c, eph.PublicKey().Bytes())
	if err != nil {
		return fmt.Errorf("token ECDH self-test: %w", err)
	}
	defer clear(got)
	if !bytes.Equal(got, want) {
		return errors.New("token ECDH self-test: the token's shared secret differs from the public key's")
	}
	return nil
}

// ReadTokenPublicKey reads the RSA public key identified by uri's id from a
// PKCS#11 token, without logging in. `machine add --pkcs11` registers an
// existing public key (no decrypt happens), so it is no-PIN by design — and
// on tokens like SoftHSM, RSA private-key objects are CKA_PRIVATE=true and
// hidden pre-login anyway, so a login isn't even available here as a fallback.
// It opens a session and delegates to pkcs11.Session.RSAPublicKeyByID, which
// reads from the CKO_PUBLIC_KEY object (always visible pre-login) or, failing
// that, a CKO_PRIVATE_KEY object the token happens to expose without
// authentication.
func ReadTokenPublicKey(module, uri string) (*rsa.PublicKey, error) {
	token, id, err := parsePKCS11URI(uri)
	if err != nil {
		return nil, err
	}

	m, err := pkcs11.Open(module)
	if err != nil {
		return nil, err
	}
	defer func() { _ = m.Close() }()

	sess, err := m.OpenSession(token)
	if err != nil {
		return nil, err
	}
	defer func() { _ = sess.Close() }()

	pub, err := sess.RSAPublicKeyByID(id)
	if err != nil {
		return nil, fmt.Errorf("read RSA public key from token: %w", err)
	}
	return pub, nil
}

// selfTestOAEP wraps a random AES key to pub and unwraps it on the token to
// determine which mechanism the token can perform, returning "native" or "raw".
// oaepTokenOps is the part of *pkcs11.Session selfTestOAEP uses (a seam).
type oaepTokenOps interface {
	DecryptOAEPSHA256(priv pkcs11.Object, ct []byte) ([]byte, error)
	DecryptRawRSA(priv pkcs11.Object, ct []byte) ([]byte, error)
}

func selfTestOAEP(sess oaepTokenOps, priv pkcs11.Object, pub *rsa.PublicKey) (string, error) {
	aes, err := nvcrypto.GenerateAESKey()
	if err != nil {
		return "", fmt.Errorf("self-test: generate AES key: %w", err)
	}
	ct, err := nvcrypto.WrapKey(pub, aes)
	if err != nil {
		return "", fmt.Errorf("self-test: wrap key: %w", err)
	}

	// DecryptOAEPSHA256 already retries transient TPM failures internally, so a
	// single probe suffices here: success means native OAEP-SHA256; a hard error
	// (captured for diagnostics) or a non-matching decrypt falls through to raw.
	got, nativeErr := sess.DecryptOAEPSHA256(priv, ct)
	if nativeErr == nil && bytes.Equal(got, aes) {
		return oaepModeNative, nil
	}

	// A token/PIN state error (wrong per-use PIN for a CKA_ALWAYS_AUTHENTICATE
	// key, token removed, no PIN) is not a mechanism problem: the raw path
	// would only spend a second per-use login with the same PIN (review 8).
	if nativeErr != nil && pkcs11.IsTokenStateError(nativeErr) {
		return "", fmt.Errorf("token cannot perform OAEP-SHA256 unwrap: %w", nativeErr)
	}

	// Fall back to raw RSA + software OAEP unpad. Reached when the token lacks
	// native OAEP-SHA256 (ErrMechanismUnsupported) or returned a mismatch.
	if raw, err := sess.DecryptRawRSA(priv, ct); err == nil {
		k := (pub.N.BitLen() + 7) / 8
		if got, err := nvcrypto.UnpadOAEPSHA256(raw, k); err == nil && bytes.Equal(got, aes) {
			return oaepModeRaw, nil
		}
	}

	// Surface the underlying native error (previously swallowed) so a genuine
	// failure is diagnosable instead of a bare "cannot perform" message.
	if nativeErr != nil {
		return "", fmt.Errorf("token cannot perform OAEP-SHA256 unwrap: %w", nativeErr)
	}
	return "", errors.New("token cannot perform OAEP-SHA256 unwrap")
}

// parsePKCS11URI is a minimal RFC7512 parser extracting the token label and the
// percent-decoded key id. It intentionally supports only the attributes nvolt
// needs (token, id) and adds no dependency.
func parsePKCS11URI(uri string) (token string, id []byte, err error) {
	rest, ok := strings.CutPrefix(uri, "pkcs11:")
	if !ok {
		return "", nil, fmt.Errorf("not a pkcs11 URI: %q", uri)
	}
	for _, part := range strings.Split(rest, ";") {
		key, val, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		switch key {
		case "token":
			token, err = url.PathUnescape(val)
			if err != nil {
				return "", nil, fmt.Errorf("pkcs11 URI token=: %w", err)
			}
		case "id":
			dec, derr := url.PathUnescape(val)
			if derr != nil {
				return "", nil, fmt.Errorf("pkcs11 URI id=: %w", derr)
			}
			id = []byte(dec)
		}
	}
	if token == "" {
		return "", nil, fmt.Errorf("pkcs11 URI missing token=: %q", uri)
	}
	if len(id) == 0 {
		return "", nil, fmt.Errorf("pkcs11 URI missing id=: %q", uri)
	}
	return token, id, nil
}

// ParsePKCS11URI exports parsePKCS11URI's parsing (token=/id= extraction with
// RFC7512 percent-decoding) so other packages can verify a URI they built
// decodes back to the token/id they intended, without duplicating the parse
// logic Enroll uses at runtime.
func ParsePKCS11URI(uri string) (token string, id []byte, err error) {
	return parsePKCS11URI(uri)
}

// pkcs11Decrypter is a crypto.Decrypter backed by an open, logged-in PKCS#11
// session. Public() returns the machine's stored public key; Decrypt() unwraps
// on the token per the enrolled oaep_mode.
type pkcs11Decrypter struct {
	src  types.KeySource
	pub  *rsa.PublicKey
	sess *pkcs11.Session
	priv pkcs11.Object
}

// Public returns the machine's stored public key.
func (d *pkcs11Decrypter) Public() crypto.PublicKey { return d.pub }

// Decrypt unwraps a ciphertext on the token. All failures return the single
// opaque errUnwrap so no padding-oracle signal leaks.
func (d *pkcs11Decrypter) Decrypt(_ io.Reader, wrapped []byte, _ crypto.DecrypterOpts) ([]byte, error) {
	// opaque keeps every ciphertext-dependent failure the single errUnwrap;
	// token/PIN state errors (token removed, per-use PIN of a
	// CKA_ALWAYS_AUTHENTICATE key) carry no padding signal and are shown
	// (rc2 item 24 F).
	opaque := func(err error) error {
		if pkcs11.IsTokenStateError(err) {
			return fmt.Errorf("pkcs11: unwrap failed: %w", err)
		}
		return errUnwrap
	}
	switch d.src.OAEPMode {
	case oaepModeNative:
		out, err := d.sess.DecryptOAEPSHA256(d.priv, wrapped)
		if err != nil {
			return nil, opaque(err)
		}
		return out, nil
	case oaepModeRaw:
		raw, err := d.sess.DecryptRawRSA(d.priv, wrapped)
		if err != nil {
			return nil, opaque(err)
		}
		out, err := nvcrypto.UnpadOAEPSHA256(raw, (d.pub.N.BitLen()+7)/8)
		if err != nil {
			return nil, errUnwrap
		}
		return out, nil
	default:
		return nil, errUnwrap
	}
}

// loadPKCS11Decrypter returns a crypto.Decrypter bound to the enrolled key on
// the token's shared logged-in session (acquireToken: opened and logged in
// here unless the tpm sealer already holds it) plus a close func that
// releases it. The public key comes from the machine's stored PEM (not the
// token), matching the software backend.
func loadPKCS11Decrypter(src *types.KeySource) (crypto.Decrypter, func() error, error) {
	pub, err := machinePublicKey()
	if err != nil {
		return nil, nil, err
	}
	_, id, err := parsePKCS11URI(src.URI)
	if err != nil {
		return nil, nil, err
	}

	sess, release, err := acquireToken(src)
	if err != nil {
		return nil, nil, err
	}

	priv, err := sess.FindRSAPrivateKey(id)
	if err != nil {
		_ = release()
		return nil, nil, err
	}

	dec := &pkcs11Decrypter{src: *src, pub: pub, sess: sess, priv: priv}
	return dec, release, nil
}

// loginSession authenticates sess the way every PKCS#11 entry point does
// (enroll, the RSA decrypt path, the tpm sealer):
//   - CKF_PROTECTED_AUTHENTICATION_PATH: the reader/pinpad collects the PIN;
//     never prompt in the app and never call pin().
//   - !CKF_LOGIN_REQUIRED: no login at all.
//   - otherwise (e.g. YubiKey PIV): pin() per the --pin-mode logic; an empty
//     PIN (pin_mode=none) skips C_Login.
//
// A token another session of this process already logged in
// (CKR_USER_ALREADY_LOGGED_IN) counts as success (Session.Login handles it).
func loginSession(sess *pkcs11.Session, pin func() (string, error)) error {
	switch {
	case sess.ProtectedAuthPath():
		return sess.LoginProtected()
	case !sess.LoginRequired():
		// The built-in sealed module's empty-PIN token (pin_mode none, rc2
		// item 24 B) needs C_Login("") to show its private objects;
		// Login("") is a no-op for every other token.
		return sess.Login("")
	default:
		p, err := pin()
		if err != nil {
			return err
		}
		return sess.Login(p) // "" (pin_mode none): see above
	}
}

// resolvePIN returns the PIN for the given pin_mode. It delegates entirely to
// internal/pinentry.Read, which implements the identical "env"/"prompt"/
// "none" logic used at enroll time (init/join --pkcs11, `pqvolt rebind
// --pkcs11`); kept as its own function since internal/keyprovider call sites
// reference resolvePIN by name.
func resolvePIN(mode string) (string, error) {
	return pinentry.Read(mode)
}

// machinePublicKey loads this machine's stored public key from machine-info.json.
func machinePublicKey() (*rsa.PublicKey, error) {
	mi, err := vault.LoadMachineInfo()
	if err != nil {
		return nil, err
	}
	if mi.PublicKey == "" {
		return nil, errors.New("machine info has no public key")
	}
	return nvcrypto.DecodePublicKeyPEM([]byte(mi.PublicKey))
}

// pkcs11ECKey is a hybrid.ClassicalKey backed by an EC private key on a
// PKCS#11 token: Recover runs ECDH on the token (Session.ECDH: derive, read
// Z, left-pad to the curve size, destroy the derived object).
type pkcs11ECKey struct {
	kt    string
	curve pkcs11.Curve
	sess  *pkcs11.Session
	priv  pkcs11.Object
}

func (k *pkcs11ECKey) KeyType() string { return k.kt }

// Recover returns Z = ECDH(token key, ephemeral peer point classicalCT).
func (k *pkcs11ECKey) Recover(classicalCT []byte) ([]byte, error) {
	if len(classicalCT) != k.curve.PointLen() {
		return nil, fmt.Errorf("pkcs11: %s classical ciphertext is %d bytes, want %d", k.kt, len(classicalCT), k.curve.PointLen())
	}
	return k.sess.ECDH(k.priv, k.curve, classicalCT)
}

// loadPKCS11ClassicalKey returns the EC machine key on the token named by
// src (shared logged-in session, acquireToken) for a machine of key_type kt
// whose published public key is spkiPEM. The token key must still be that
// key (same SPKI) and hardware-protected.
func loadPKCS11ClassicalKey(src *types.KeySource, kt, spkiPEM string) (hybrid.ClassicalKey, func() error, error) {
	c, ok := pkcs11.CurveByKeyType(kt)
	if !ok {
		return nil, nil, fmt.Errorf("pkcs11: key_type %q is not an EC token key type", kt)
	}
	want, err := spkiFromPEM(spkiPEM)
	if err != nil {
		return nil, nil, err
	}
	_, id, err := parsePKCS11URI(src.URI)
	if err != nil {
		return nil, nil, err
	}
	sess, release, err := acquireToken(src)
	if err != nil {
		return nil, nil, err
	}
	fail := func(err error) (hybrid.ClassicalKey, func() error, error) {
		_ = release()
		return nil, nil, err
	}
	priv, err := sess.FindECPrivateKey(id)
	if err != nil {
		return fail(err)
	}
	tc, _, der, err := sess.ECPublicKeyByID(id)
	if err != nil {
		return fail(fmt.Errorf("read EC public key from token: %w", err))
	}
	if tc.KeyType != kt || !bytes.Equal(der, want) {
		return fail(errors.New("pkcs11: the token key does not match this machine's public key (machine-info.json); use 'pqvolt rebind --pkcs11' with the right token"))
	}
	if err := sess.CheckECKeyProtected(priv); err != nil {
		return fail(err)
	}
	return &pkcs11ECKey{kt: kt, curve: c, sess: sess, priv: priv}, release, nil
}

// TokenAESGCMProbe returns the SealerCaps.TokenAESGCM probe for src's token
// (rc2 item 24 E): a no-login listing of the module and the token's
// AES-KEY-GEN / AES-GCM mechanism info. The built-in TPM module is not
// probed (nil): the TPM sealer is its usual choice and opening it a second
// time in the same process is avoided.
func TokenAESGCMProbe(src *types.KeySource) func() Tri {
	if src == nil || src.Source != sourcePKCS11 {
		return nil
	}
	token, _, err := ParsePKCS11URI(src.URI)
	if err != nil || HardwareForModule(src.Module, token) == HardwareTPM {
		return nil
	}
	return func() Tri {
		toks, err := pkcs11.ListTokensAndKeys(src.Module)
		if err != nil {
			return TriUnknown
		}
		for _, t := range toks {
			if t.Label != token {
				continue
			}
			switch ok, known := t.AESGCMSupport(); {
			case !known:
				return TriUnknown
			case ok:
				return TriYes
			default:
				return TriNo
			}
		}
		return TriUnknown
	}
}

// sealerTokenLabel is the token label in a PKCS#11 URI ("" if unparsable).
func sealerTokenLabel(uri string) string {
	tok, _, err := ParsePKCS11URI(uri)
	if err != nil {
		return ""
	}
	return tok
}
