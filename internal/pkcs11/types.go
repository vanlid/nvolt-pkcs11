package pkcs11

import (
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	nvcrypto "github.com/iluxav/nvolt/internal/crypto"
)

// DiscoveredModule describes one PKCS#11 provider found by DetectModules.
// Source records how it was discovered ("p11-kit", "path", "registry",
// "embedded" or "builtin") so callers can label and order the results
// sensibly. It lives here (untagged) rather than beside a loader-specific
// DetectModules because it is a plain data type shared across build variants.
//
// Name is the concise, user-facing label shown by default in `pkcs11 list` and
// the enrollment picker (e.g. "Built-in TPM module", "OpenSC"); Label carries
// the technical detail ("wolfPKCS11 (built-in, TPM)", the module basename)
// surfaced only at -v alongside Path/Source. Path is never displayed at the
// default level and remains the stored/CLI identifier (a real path or the
// "embedded"/"builtin" sentinel), unchanged by the display split.
type DiscoveredModule struct {
	Path   string
	Name   string
	Label  string
	Source string
}

// friendlyModuleName maps a PKCS#11 module's file basename to a short,
// user-facing name for the picker and `pkcs11 list` (e.g. "opensc-pkcs11.so"
// -> "OpenSC"), so the default display carries no path or vendor library name.
// An unrecognized module falls back to its basename unchanged.
func friendlyModuleName(basename string) string {
	lower := strings.ToLower(filepath.Base(basename))
	switch {
	case strings.Contains(lower, "opensc"):
		return "OpenSC"
	case strings.Contains(lower, "ykcs11"):
		return "YubiKey"
	case strings.Contains(lower, "p11-kit"):
		return "p11-kit"
	case strings.Contains(lower, "softhsm"):
		return "SoftHSM"
	default:
		return filepath.Base(basename)
	}
}

// CKRV is a PKCS#11 CK_RV return code.
type CKRV uintptr

const (
	CKR_OK                     CKRV = 0x00000000
	CKR_ARGUMENTS_BAD          CKRV = 0x00000007
	CKR_FUNCTION_NOT_SUPPORTED CKRV = 0x00000054
	CKR_MECHANISM_INVALID      CKRV = 0x00000070

	CKR_ATTRIBUTE_TYPE_INVALID  CKRV = 0x00000012
	CKR_ATTRIBUTE_VALUE_INVALID CKRV = 0x00000013
	CKR_KEY_SIZE_RANGE          CKRV = 0x00000062
	CKR_MECHANISM_PARAM_INVALID CKRV = 0x00000071
	CKR_TEMPLATE_INCONSISTENT   CKRV = 0x000000D1
	CKR_TEMPLATE_INCOMPLETE     CKRV = 0x000000D0
	CKR_ATTRIBUTE_SENSITIVE     CKRV = 0x00000011
	CKR_USER_ALREADY_LOGGED_IN  CKRV = 0x00000100
	CKR_BUFFER_TOO_SMALL        CKRV = 0x00000150
	// CKR_CRYPTOKI_NOT_INITIALIZED is also what a call on a closed Module
	// returns (its worker has stopped; see Module.call).
	CKR_CRYPTOKI_NOT_INITIALIZED     CKRV = 0x00000190
	CKR_CRYPTOKI_ALREADY_INITIALIZED CKRV = 0x00000191
)

// aesKeyGenUnsupported reports whether a C_GenerateKey(CKM_AES_KEY_GEN) failure
// means "this token cannot make that AES key" (mechanism, key size or template
// attribute rejected) rather than a device/session/PIN failure. Only the former
// may drive the AES-256 -> AES-128 sealing fallback; anything else is surfaced.
func aesKeyGenUnsupported(rv CKRV) bool {
	switch rv {
	case CKR_MECHANISM_INVALID, CKR_MECHANISM_PARAM_INVALID, CKR_KEY_SIZE_RANGE,
		CKR_ATTRIBUTE_VALUE_INVALID, CKR_ATTRIBUTE_TYPE_INVALID,
		CKR_TEMPLATE_INCONSISTENT, CKR_FUNCTION_NOT_SUPPORTED:
		return true
	}
	return false
}

// aesGCMUnsupported reports whether a C_EncryptInit/C_DecryptInit(CKM_AES_GCM)
// or C_Encrypt/C_Decrypt failure means the token lacks GCM (or our CK_GCM_PARAMS), mirroring the
// OAEP classification (CKR_ARGUMENTS_BAD included, as for OAEP).
func aesGCMUnsupported(rv CKRV) bool {
	switch rv {
	case CKR_MECHANISM_INVALID, CKR_MECHANISM_PARAM_INVALID, CKR_ARGUMENTS_BAD,
		CKR_FUNCTION_NOT_SUPPORTED:
		return true
	}
	return false
}

// ErrWeakSecretKey marks an existing secret key under the sealing-key label
// that is not an AES key with CKA_SENSITIVE=true and CKA_EXTRACTABLE=false.
// nvolt never creates such a key, so the sealer refuses to use it.
var ErrWeakSecretKey = errors.New("pkcs11: secret key is not a sensitive, non-extractable AES key")

// checkSealingKeyAttrs checks the raw CKA_KEY_TYPE (a native-endian CK_ULONG
// of 4 or 8 bytes), CKA_SENSITIVE and CKA_EXTRACTABLE (CK_BBOOL) values of a
// sealing key, shared by both loaders' Session.VerifySealingKey.
func checkSealingKeyAttrs(keyType, sensitive, extractable []byte) error {
	var kt uint64
	switch len(keyType) {
	case 4:
		kt = uint64(binary.NativeEndian.Uint32(keyType))
	case 8:
		kt = binary.NativeEndian.Uint64(keyType)
	default:
		return fmt.Errorf("%w: CKA_KEY_TYPE is %d bytes", ErrWeakSecretKey, len(keyType))
	}
	var problems []string
	if kt != uint64(CKK_AES) {
		problems = append(problems, fmt.Sprintf("CKA_KEY_TYPE=%#x, not CKK_AES", kt))
	}
	if len(sensitive) != 1 || sensitive[0] == 0 {
		problems = append(problems, "CKA_SENSITIVE is not true")
	}
	if len(extractable) != 1 || extractable[0] != 0 {
		problems = append(problems, "CKA_EXTRACTABLE is not false")
	}
	if len(problems) > 0 {
		return fmt.Errorf("%w: %s", ErrWeakSecretKey, strings.Join(problems, ", "))
	}
	return nil
}

// Object classes, key types, session/user flags, mechanisms.
const (
	CKO_CERTIFICATE    uintptr = 1
	CKO_PUBLIC_KEY     uintptr = 2
	CKO_PRIVATE_KEY    uintptr = 3
	CKK_RSA            uintptr = 0
	CKF_RW_SESSION     uintptr = 2
	CKF_SERIAL_SESSION uintptr = 4
	CKU_SO             uintptr = 0
	CKU_USER           uintptr = 1
	CKM_RSA_PKCS_OAEP  uintptr = 0x00000009
	CKM_RSA_X_509      uintptr = 0x00000003
	CKG_MGF1_SHA256    uintptr = 0x00000002
	CKZ_DATA_SPECIFIED uintptr = 1
	CKM_SHA256         uintptr = 0x00000250

	CKM_RSA_PKCS_KEY_PAIR_GEN uintptr = 0x00000000

	// AES secret keys + AES-GCM, for the "tpm" seed sealer.
	CKO_SECRET_KEY  uintptr = 4
	CKK_AES         uintptr = 0x0000001F
	CKM_AES_KEY_GEN uintptr = 0x00001080
	CKM_AES_GCM     uintptr = 0x00001087

	// EC keys and ECDH (rc2 items 19-20): the PKCS#11 EC key provider.
	CKK_EC              uintptr = 0x00000003
	CKK_GENERIC_SECRET  uintptr = 0x00000010
	CKK_EC_EDWARDS      uintptr = 0x00000040
	CKK_EC_MONTGOMERY   uintptr = 0x00000041
	CKM_EC_KEY_PAIR_GEN uintptr = 0x00001040
	CKM_ECDH1_DERIVE    uintptr = 0x00001050
	CKD_NULL            uintptr = 0x00000001
)

// CK_MECHANISM_INFO.flags bits used for capability probing.
const (
	CKF_DECRYPT           uintptr = 0x00000200
	CKF_GENERATE_KEY_PAIR uintptr = 0x00010000
	CKF_DERIVE            uintptr = 0x00080000
)

// AES-GCM parameters nvolt always uses: a 96-bit IV supplied by the caller
// (CK_GCM_PARAMS.ulIvBits) and a 128-bit tag (ulTagBits).
const (
	gcmTagBits = 128
	gcmTagSize = gcmTagBits / 8
)

// CK_TOKEN_INFO.flags bits (Cryptoki 2.40 SS9.5.1) that drive PIN-handling
// auto-detection: CKF_LOGIN_REQUIRED tells us whether C_Login is needed at
// all, and CKF_PROTECTED_AUTHENTICATION_PATH tells us the reader/pinpad
// collects the PIN out-of-band, so the application must call C_Login with a
// NULL PIN rather than supplying one.
const (
	CKF_LOGIN_REQUIRED                uintptr = 0x00000004
	CKF_PROTECTED_AUTHENTICATION_PATH uintptr = 0x00000100
)

// CK_TOKEN_INFO.flags bits (Cryptoki 2.40 §9.5.1) that drive blank-token
// auto-initialization: CKF_TOKEN_INITIALIZED is set once the token has been
// initialized (C_InitToken run), and CKF_USER_PIN_INITIALIZED is set once the
// normal-user PIN has been established (C_InitPIN run). A token missing either
// makes C_Login(CKU_USER) fail with CKR_USER_PIN_NOT_INITIALIZED, so nvolt
// brings it up transparently before use (see Module.EnsureTokenInitialized).
const (
	CKF_TOKEN_INITIALIZED    uintptr = 0x00000400
	CKF_USER_PIN_INITIALIZED uintptr = 0x00000008
	// CKF_USER_PIN_TO_BE_CHANGED / CKF_SO_PIN_TO_BE_CHANGED: the built-in
	// module (TPM-sealed token key, rc2 item 24 B) sets them while a PIN is
	// still on the legacy software scheme (a store written by p11/rc1);
	// C_SetPIN moves it to the TPM-sealed scheme (see legacy.go).
	CKF_USER_PIN_TO_BE_CHANGED uintptr = 0x00080000
	CKF_SO_PIN_TO_BE_CHANGED   uintptr = 0x00800000
)

// tokenNeedsInit reports whether a token's CK_TOKEN_INFO.flags indicate it must
// be initialized before it can be used to create or use keys: either the token
// itself has never been initialized (CKF_TOKEN_INITIALIZED clear) or its
// normal-user PIN has never been set (CKF_USER_PIN_INITIALIZED clear). When
// both bits are set the token is already live and must NEVER be re-initialized
// (C_InitToken would wipe every key on it), so this returns false.
func tokenNeedsInit(flags uintptr) bool {
	return flags&CKF_TOKEN_INITIALIZED == 0 || flags&CKF_USER_PIN_INITIALIZED == 0
}

// CK_SLOT_INFO.flags: CKF_HW_SLOT says the slot is a hardware slot (a reader,
// a device), as opposed to a software token such as SoftHSM (rc2 item 24 D).
const CKF_HW_SLOT uintptr = 0x00000004

// Attribute types.
const (
	CKA_CLASS           uintptr = 0x00000000
	CKA_KEY_TYPE        uintptr = 0x00000100
	CKA_ID              uintptr = 0x00000102
	CKA_LABEL           uintptr = 0x00000003
	CKA_TOKEN           uintptr = 0x00000001
	CKA_PRIVATE         uintptr = 0x00000002
	CKA_SENSITIVE       uintptr = 0x00000103
	CKA_ENCRYPT         uintptr = 0x00000104
	CKA_DECRYPT         uintptr = 0x00000105
	CKA_WRAP            uintptr = 0x00000106
	CKA_UNWRAP          uintptr = 0x00000107
	CKA_SIGN            uintptr = 0x00000108
	CKA_VERIFY          uintptr = 0x0000010A
	CKA_MODULUS         uintptr = 0x00000120
	CKA_MODULUS_BITS    uintptr = 0x00000121
	CKA_PUBLIC_EXPONENT uintptr = 0x00000122

	CKA_PRIVATE_EXPONENT uintptr = 0x00000123
	CKA_PRIME_1          uintptr = 0x00000124
	CKA_PRIME_2          uintptr = 0x00000125
	CKA_EXPONENT_1       uintptr = 0x00000126
	CKA_EXPONENT_2       uintptr = 0x00000127
	CKA_COEFFICIENT      uintptr = 0x00000128

	CKA_VALUE_LEN   uintptr = 0x00000161
	CKA_EXTRACTABLE uintptr = 0x00000162

	// Key-protection attributes (rc2 item 24 D/F).
	CKA_LOCAL               uintptr = 0x00000163
	CKA_NEVER_EXTRACTABLE   uintptr = 0x00000164
	CKA_ALWAYS_AUTHENTICATE uintptr = 0x00000202

	CKA_VALUE     uintptr = 0x00000011
	CKA_DERIVE    uintptr = 0x0000010C
	CKA_EC_PARAMS uintptr = 0x00000180
	CKA_EC_POINT  uintptr = 0x00000181
)

func (r CKRV) String() string { return ckrvName(r) }

// ckrvName renders a CKRV as a human-readable string, naming the codes nvolt
// distinguishes and hex-formatting the rest.
// ckrvNames maps common Cryptoki return values to their names, so errors read
// as e.g. "CKR_PIN_INCORRECT" instead of a raw hex code.
var ckrvNames = map[CKRV]string{
	0x00:  "CKR_OK",
	0x01:  "CKR_CANCEL",
	0x05:  "CKR_GENERAL_ERROR",
	0x06:  "CKR_FUNCTION_FAILED",
	0x07:  "CKR_ARGUMENTS_BAD",
	0x11:  "CKR_ATTRIBUTE_SENSITIVE",
	0x12:  "CKR_ATTRIBUTE_TYPE_INVALID",
	0x13:  "CKR_ATTRIBUTE_VALUE_INVALID",
	0x30:  "CKR_DEVICE_ERROR",
	0x31:  "CKR_DEVICE_MEMORY",
	0x32:  "CKR_DEVICE_REMOVED",
	0x54:  "CKR_FUNCTION_NOT_SUPPORTED",
	0x40:  "CKR_ENCRYPTED_DATA_INVALID",
	0x41:  "CKR_ENCRYPTED_DATA_LEN_RANGE",
	0x60:  "CKR_KEY_HANDLE_INVALID",
	0x62:  "CKR_KEY_SIZE_RANGE",
	0x63:  "CKR_KEY_TYPE_INCONSISTENT",
	0x68:  "CKR_KEY_FUNCTION_NOT_PERMITTED",
	0x70:  "CKR_MECHANISM_INVALID",
	0x71:  "CKR_MECHANISM_PARAM_INVALID",
	0x82:  "CKR_OBJECT_HANDLE_INVALID",
	0xA0:  "CKR_PIN_INCORRECT",
	0xA1:  "CKR_PIN_INVALID",
	0xA2:  "CKR_PIN_LEN_RANGE",
	0xA3:  "CKR_PIN_EXPIRED",
	0xA4:  "CKR_PIN_LOCKED",
	0xB0:  "CKR_SESSION_CLOSED",
	0xB3:  "CKR_SESSION_HANDLE_INVALID",
	0xB5:  "CKR_SESSION_READ_ONLY",
	0xD0:  "CKR_TEMPLATE_INCOMPLETE",
	0xD1:  "CKR_TEMPLATE_INCONSISTENT",
	0xE0:  "CKR_TOKEN_NOT_PRESENT",
	0xE1:  "CKR_TOKEN_NOT_RECOGNIZED",
	0xE2:  "CKR_TOKEN_WRITE_PROTECTED",
	0x100: "CKR_USER_ALREADY_LOGGED_IN",
	0x101: "CKR_USER_NOT_LOGGED_IN",
	0x102: "CKR_USER_PIN_NOT_INITIALIZED",
	0x103: "CKR_USER_TYPE_INVALID",
	0x150: "CKR_BUFFER_TOO_SMALL",
	0x190: "CKR_CRYPTOKI_NOT_INITIALIZED",
	0x191: "CKR_CRYPTOKI_ALREADY_INITIALIZED",
}

// Robustness (rc2 item 24 F).
const (
	CKR_DEVICE_REMOVED         CKRV = 0x00000032
	CKR_SESSION_CLOSED         CKRV = 0x000000B0
	CKR_SESSION_HANDLE_INVALID CKRV = 0x000000B3
	CKR_TOKEN_NOT_PRESENT      CKRV = 0x000000E0
	CKR_USER_NOT_LOGGED_IN     CKRV = 0x00000101

	// CKU_CONTEXT_SPECIFIC is the C_Login user type for the per-operation
	// login a CKA_ALWAYS_AUTHENTICATE key needs (e.g. PIV slot 9C).
	CKU_CONTEXT_SPECIFIC uintptr = 2
)

// ErrTokenRemoved marks a failure because the token was removed (or its
// session died) during the run: CKR_DEVICE_REMOVED, CKR_TOKEN_NOT_PRESENT,
// CKR_SESSION_CLOSED, CKR_SESSION_HANDLE_INVALID.
// ErrEmptyCiphertext: an RSA decrypt was asked for an empty ciphertext (a
// hostile or broken wrap file). Refused before C_DecryptInit; it used to
// panic on &ct[0] (review rc1 L19).
var ErrEmptyCiphertext = errors.New("pkcs11: empty ciphertext")

var ErrTokenRemoved = errors.New("the token was removed or its session was lost during the operation: reconnect it and run the command again")

// tokenGone reports the return codes that mean ErrTokenRemoved.
func tokenGone(rv CKRV) bool {
	switch rv {
	case CKR_DEVICE_REMOVED, CKR_TOKEN_NOT_PRESENT, CKR_SESSION_CLOSED, CKR_SESSION_HANDLE_INVALID:
		return true
	}
	return false
}

// ckErr is the error for a failed Cryptoki call op: "op: CKR_NAME", wrapping
// ErrTokenRemoved for the token-gone codes.
func ckErr(op string, rv CKRV) error {
	if tokenGone(rv) {
		return fmt.Errorf("%s: %s: %w", op, rv, ErrTokenRemoved)
	}
	return fmt.Errorf("%s: %s", op, rv)
}

// ErrAlwaysAuthNoPIN: the key needs a PIN for every operation
// (CKA_ALWAYS_AUTHENTICATE) and the session has none (pin_mode none).
var ErrAlwaysAuthNoPIN = errors.New("this key needs the PIN for every use (CKA_ALWAYS_AUTHENTICATE, e.g. YubiKey PIV slot 9C) " +
	"and no PIN was given (pin_mode none): use pin_mode prompt or env, or a key in a slot without that policy (e.g. 9D)")

// ErrContextLogin marks a failed context-specific login (wrong PIN, locked
// PIN, ...) for a CKA_ALWAYS_AUTHENTICATE key.
var ErrContextLogin = errors.New("the per-use PIN check of a CKA_ALWAYS_AUTHENTICATE key failed")

// IsTokenStateError reports errors that say something about the token or
// the PIN, never about the ciphertext (no padding-oracle signal), so callers
// that otherwise return one opaque unwrap error may show them.
func IsTokenStateError(err error) bool {
	return errors.Is(err, ErrTokenRemoved) || errors.Is(err, ErrAlwaysAuthNoPIN) || errors.Is(err, ErrContextLogin)
}

// ErrDuplicateTokenLabel: several connected tokens carry the label a key
// source names, so the token cannot be chosen (rc2 item 24 F).
var ErrDuplicateTokenLabel = errors.New("several tokens have this label")

// duplicateLabelErr refuses to pick one of n tokens labelled label. pqvolt's
// PKCS#11 URIs name a token by label only (token=...), so a --pkcs11-uri
// cannot tell them apart either: only one of them may be connected.
func duplicateLabelErr(label string, n int) error {
	return fmt.Errorf("%w: %d connected tokens are labelled %q (e.g. two YubiKeys), and pqvolt identifies a token by "+
		"its label (the token= part of --pkcs11-uri), so it will not guess: connect only the one you mean, "+
		"or give one of them another label with its own tool", ErrDuplicateTokenLabel, n, label)
}

// noTokenErr: no connected token has the label.
func noTokenErr(label string) error {
	return fmt.Errorf("no token with label %q (is it connected?)", label)
}

// alwaysAuthenticate reports whether a CKA_ALWAYS_AUTHENTICATE value is true.
func alwaysAuthenticate(v []byte, err error) bool {
	return err == nil && len(v) == 1 && v[0] != 0
}

// cryptokiCallError formats a failed Cryptoki call as "<fn>: CKR_<NAME>" (the
// form the release smoke test matches), never a bare hex code.
func cryptokiCallError(fn string, r CKRV) error {
	return fmt.Errorf("%s: %s", fn, ckrvName(r))
}

func ckrvName(r CKRV) string {
	if name, ok := ckrvNames[r]; ok {
		return name
	}
	return fmt.Sprintf("CKR_0x%08X", uintptr(r))
}

// KeyInfo describes an RSA key discovered on a token. Discovery runs without a
// PIN, so on tokens that hide private objects until login (e.g. SoftHSM) the
// data is read from the matching public-key object, which shares the same
// CKA_ID/CKA_LABEL and modulus.
type KeyInfo struct {
	TokenLabel string
	Label      string
	ID         []byte
	Bits       int
	// Fingerprint is the "SHA256:<base64>" fingerprint of the key's RSA public
	// half, computed the same way as a machine's identity fingerprint
	// (crypto.GenerateFingerprint) so the two are directly comparable. It is
	// best-effort: empty when the public key or exponent could not be read
	// during no-login discovery.
	Fingerprint string
	// KeyType is what kind of key this is (rc2 items 19-20): "rsa" (also
	// the zero value "", for listings built before EC support), p256, p384,
	// p521, secp256k1, "ec" (another or unparsable curve), ed25519, x25519,
	// ed448, x448, or "unknown" (CKKeyType says which). Whether pqvolt can
	// use it on this hardware is the key provider's capability table.
	KeyType string
	// Curve is the curve OID (or name) of an "ec" key, for display.
	Curve string
	// CKKeyType is the raw CKA_KEY_TYPE (for "unknown" keys).
	CKKeyType uintptr
	// PublicKeyDER is the key's SubjectPublicKeyInfo when the public half
	// was readable (RSA and supported EC curves), else nil.
	PublicKeyDER []byte
	// Attrs are the key's protection attributes, as far as they were
	// readable without login (rc2 item 24 D).
	Attrs KeyAttrs
}

// KeyAttrs are the protection-relevant attributes of a key (rc2 item 24 D):
// CKA_LOCAL (made on the token by C_GenerateKey[Pair], false for an imported
// key), CKA_SENSITIVE, CKA_NEVER_EXTRACTABLE, CKA_EXTRACTABLE and
// CKA_ALWAYS_AUTHENTICATE of the private (or secret) object; CKA_LOCAL falls
// back to the public object, which carries the same value. nil = not readable
// (e.g. a private object hidden before login).
type KeyAttrs struct {
	Local, Sensitive, NeverExtractable, Extractable, AlwaysAuthenticate *bool
}

// decodeBool reads a CK_BBOOL attribute value (nil unless exactly one byte).
func decodeBool(b []byte) *bool {
	if len(b) != 1 {
		return nil
	}
	v := b[0] != 0
	return &v
}

// pubFingerprint computes the "SHA256:<base64>" fingerprint of an RSA public
// key, delegating to crypto.GenerateFingerprint so a token key's fingerprint is
// byte-for-byte comparable to a machine's identity fingerprint (shown as
// "Fingerprint:" during init). Both loader builds (purego and cgo) share it.
//
// It is best-effort and returns "" rather than a misleading value when the key
// material is not actually present: some tokens (e.g. wolfPKCS11) do not expose
// CKA_MODULUS/CKA_PUBLIC_EXPONENT until the session logs in, so a no-login
// discovery read yields a zero modulus/exponent. Fingerprinting that degenerate
// key would produce a constant that is IDENTICAL for every such key — worse than
// showing nothing, since a user could "match" two different keys — so a key
// without a real modulus (BitLen 0) or exponent (<= 0) is reported as "".
func pubFingerprint(pub *rsa.PublicKey) string {
	if pub == nil || pub.N == nil || pub.N.BitLen() == 0 || pub.E <= 0 {
		return ""
	}
	fp, err := nvcrypto.GenerateFingerprint(pub)
	if err != nil {
		return ""
	}
	return fp
}

// TokenListing describes one token seen by ListTokensAndKeys: the token's
// label and whatever RSA keys are visible on it without a PIN. Keys is empty
// (not omitted) for a token that has no RSA keys yet, so callers can render
// the token as detected while pointing the user at how to create one.
type TokenListing struct {
	Label string
	Keys  []KeyInfo
	// ObjectIDs holds the distinct CKA_IDs of every private-key, public-key
	// and certificate object visible without a PIN, of any key type (EC keys
	// and bare certificates included), so a caller can tell which IDs (e.g.
	// PIV slots) are in use even when Keys (RSA only) is empty.
	ObjectIDs [][]byte
	// ObjectsListed is true only when that enumeration fully succeeded; when
	// false, ObjectIDs is incomplete and occupancy is unknown.
	ObjectsListed bool
	// Mechs holds C_GetMechanismInfo for the mechanisms the key provider's
	// capability check needs (ProbeMechs), keyed by CKM_*; a mechanism the
	// slot answered CKR_MECHANISM_INVALID for is absent. MechsProbed is false
	// when the module did not answer definitively (then nothing is known).
	Mechs       map[uintptr]MechInfo
	MechsProbed bool
	// SealMechs / SealMechsProbed: as Mechs, for SealProbeMechs.
	SealMechs       map[uintptr]MechInfo
	SealMechsProbed bool
	// HWSlot is CKF_HW_SLOT of the slot's CK_SLOT_INFO (nil: not read).
	HWSlot *bool
	// Manufacturer and Model are CK_TOKEN_INFO.manufacturerID / model,
	// space-trimmed (the protection classification uses them, rc2 item 24 D).
	Manufacturer, Model string
	// TokenFlags is CK_TOKEN_INFO.flags (0 when not read).
	TokenFlags uintptr
}

// TokenIdentity is the identifying part of a token's CK_TOKEN_INFO (label,
// manufacturerID, model), space-trimmed.
type TokenIdentity struct {
	Label, Manufacturer, Model string
	// Flags is CK_TOKEN_INFO.flags.
	Flags uintptr
}

// SealedWolfModel is CK_TOKEN_INFO.model of the built-in wolfPKCS11 module
// built with the TPM-sealed token key (rc2 item 24 B,
// build/pkcs11/patches/tpm-sealed-key.c): the user PIN is a TPM authValue.
const SealedWolfModel = "wolfpkcs11-seal"

// LegacyPINScheme reports a token of the sealed built-in module whose USER
// PIN is still on the legacy software scheme (p11/rc1 store): the store that
// gets the full migration (backup, PIN choice, pq rotation).
func (t TokenIdentity) LegacyPINScheme() bool {
	return t.Model == SealedWolfModel && t.Flags&CKF_USER_PIN_TO_BE_CHANGED != 0
}

// LegacySOPINOnly reports a sealed-module token whose user PIN is migrated
// but whose SO PIN is still on the legacy scheme (an interrupted migration,
// or an SO PIN that differs from the user PIN).
func (t TokenIdentity) LegacySOPINOnly() bool {
	return t.Model == SealedWolfModel && t.Flags&CKF_USER_PIN_TO_BE_CHANGED == 0 && t.Flags&CKF_SO_PIN_TO_BE_CHANGED != 0
}

// MechInfo is CK_MECHANISM_INFO: key size range (bits for EC and RSA) and
// CKF_* flags.
type MechInfo struct {
	MinKeySize, MaxKeySize, Flags uintptr
}

// ProbeMechs are the mechanisms whose CK_MECHANISM_INFO discovery reads
// (TokenListing.Mechs): ECDH, EC and RSA key generation.
var ProbeMechs = []uintptr{CKM_ECDH1_DERIVE, CKM_EC_KEY_PAIR_GEN, CKM_RSA_PKCS_KEY_PAIR_GEN}

// SealProbeMechs are the mechanisms the token seed sealer needs
// (TokenListing.SealMechs, rc2 item 24 E): AES key generation and AES-GCM.
var SealProbeMechs = []uintptr{CKM_AES_KEY_GEN, CKM_AES_GCM}

// CK_MECHANISM_INFO.flags bits for the sealer probe.
const (
	CKF_ENCRYPT  uintptr = 0x00000100
	CKF_GENERATE uintptr = 0x00008000
)

// AESGCMSupport says whether the token can hold an AES key and do AES-GCM
// with it, from TokenListing.SealMechs: (true, true) yes, (false, true) no,
// (_, false) the module did not tell.
func (t TokenListing) AESGCMSupport() (supported, known bool) {
	if !t.SealMechsProbed {
		return false, false
	}
	gen, okG := t.SealMechs[CKM_AES_KEY_GEN]
	gcm, okC := t.SealMechs[CKM_AES_GCM]
	return okG && okC && gen.Flags&CKF_GENERATE != 0 && gcm.Flags&(CKF_ENCRYPT|CKF_DECRYPT) == CKF_ENCRYPT|CKF_DECRYPT, true
}
