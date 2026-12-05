//go:build pkcs11 || tpm_static

package pkcs11

// Loader-neutral EC key support on PKCS#11 tokens (rc2 items 19-20), built
// on per-loader primitives (session_ec.go for purego, session_ec_cgo.go for
// the static cgo build): findTyped, attributeValue, destroyObject,
// deriveECDH, generateECKeyPair, mechanismInfo.
//
// The ECDH recipe is the one proven on wolfPKCS11 2.2 / swtpm (item 17):
// CKM_ECDH1_DERIVE with CKD_NULL and the peer's uncompressed point into a
// session CKK_GENERIC_SECRET (PRIVATE=0, SENSITIVE=0, EXTRACTABLE=1, no
// CKA_VALUE_LEN), read CKA_VALUE, left-pad to the field size, and destroy
// the derived object on every path.

import (
	"errors"
	"fmt"
	"strings"

	"github.com/iluxav/nvolt/pkg/core/hybrid"
)

// ErrECScalarExposed is returned when a token reveals an EC private key's
// scalar (CKA_VALUE returns bytes): the key is not hardware-protected (for
// example wolfPKCS11's silent software fallback for a curve the TPM lacks).
// pqvolt never uses or keeps such a key.
var ErrECScalarExposed = errors.New("pkcs11: the token reveals this EC private key's value (CKA_VALUE), so it is not hardware-protected; pqvolt refuses it")

// tmplAttr is a loader-neutral template attribute.
type tmplAttr struct {
	typ    uintptr
	val    []byte
	isBool bool
	b      bool
}

func tBool(t uintptr, v bool) tmplAttr    { return tmplAttr{typ: t, isBool: true, b: v} }
func tBytes(t uintptr, v []byte) tmplAttr { return tmplAttr{typ: t, val: v} }
func idLabel(label string, id []byte) []tmplAttr {
	out := []tmplAttr{tBytes(CKA_LABEL, []byte(label))}
	if len(id) > 0 {
		out = append(out, tBytes(CKA_ID, id))
	}
	return out
}

// ecKeyPairTemplates are the C_GenerateKeyPair(CKM_EC_KEY_PAIR_GEN)
// templates. The private key is an ECDH-only key (DERIVE=1, SIGN=0).
//
// tpm selects the wolfPKCS11 TPM recipe (item 17): SENSITIVE=0 and
// EXTRACTABLE=1 on the private key, because wolfPKCS11 >= 2.1 makes a
// derived key at least as protected as its base key, which would make Z
// unreadable. On a TPM slot the scalar never exists on the host anyway (the
// key is a TPM blob; CKA_VALUE reads refused or empty), which
// GenerateECKeyPair verifies right after keygen. Any other token gets the
// conventional SENSITIVE=1 / EXTRACTABLE=0.
func ecKeyPairTemplates(label string, id, ecParams []byte, tpm bool) (pub, priv []tmplAttr) {
	pub = append([]tmplAttr{
		tBool(CKA_TOKEN, true),
		tBool(CKA_PRIVATE, false),
		tBytes(CKA_EC_PARAMS, ecParams),
		tBool(CKA_DERIVE, true),
	}, idLabel(label, id)...)
	priv = append([]tmplAttr{
		tBool(CKA_TOKEN, true),
		tBool(CKA_PRIVATE, true),
		tBool(CKA_DERIVE, true),
		tBool(CKA_SIGN, false),
		tBool(CKA_SENSITIVE, !tpm),
		tBool(CKA_EXTRACTABLE, tpm),
	}, idLabel(label, id)...)
	return pub, priv
}

// MechanismInfo returns C_GetMechanismInfo for mech on the session's slot.
// A mechanism the slot does not offer (CKR_MECHANISM_INVALID) wraps
// ErrMechanismUnsupported.
func (s *Session) MechanismInfo(mech uintptr) (MechInfo, error) {
	mi, rv := s.mechanismInfo(mech)
	switch rv {
	case CKR_OK:
		return mi, nil
	case CKR_MECHANISM_INVALID:
		return MechInfo{}, fmt.Errorf("C_GetMechanismInfo(0x%x): %s: %w", mech, rv, ErrMechanismUnsupported)
	}
	return MechInfo{}, fmt.Errorf("C_GetMechanismInfo(0x%x): %s", mech, rv)
}

// ProbeMechanisms reads CK_MECHANISM_INFO for ProbeMechs. probed is false
// when any answer was neither CKR_OK nor CKR_MECHANISM_INVALID (the module
// cannot tell, e.g. CKR_FUNCTION_NOT_SUPPORTED): callers then fall back to
// the static capability table.
func (s *Session) ProbeMechanisms() (mechs map[uintptr]MechInfo, probed bool) {
	return s.probeMechList(ProbeMechs)
}

// ProbeSealMechanisms is ProbeMechanisms for SealProbeMechs (AES key
// generation and AES-GCM, rc2 item 24 E), kept separate so a module that
// cannot answer for AES does not hide its EC/RSA answers.
func (s *Session) ProbeSealMechanisms() (mechs map[uintptr]MechInfo, probed bool) {
	return s.probeMechList(SealProbeMechs)
}

func (s *Session) probeMechList(list []uintptr) (mechs map[uintptr]MechInfo, probed bool) {
	mechs = map[uintptr]MechInfo{}
	probed = true
	for _, m := range list {
		mi, rv := s.mechanismInfo(m)
		switch rv {
		case CKR_OK:
			mechs[m] = mi
		case CKR_MECHANISM_INVALID:
		default:
			probed = false
		}
	}
	return mechs, probed
}

// HasKeys reports whether any private- or public-key object (of any type)
// is visible on the session's token. `pkcs11 generate` only creates a key on
// a token without one; log in first on tokens that hide private objects.
func (s *Session) HasKeys() (bool, error) {
	for _, class := range []uintptr{CKO_PRIVATE_KEY, CKO_PUBLIC_KEY} {
		objs, err := s.findTyped(class, 0, true, nil)
		if err != nil {
			return false, err
		}
		if len(objs) > 0 {
			return true, nil
		}
	}
	return false, nil
}

// listKeysOnToken returns every key on the session's token, one KeyInfo per
// distinct CKA_ID: the RSA keys (listRSAKeysOnToken) plus EC, Edwards,
// Montgomery and unknown key types, classified (KeyInfo.KeyType) but not
// judged: whether pqvolt can use a key on this hardware is the key
// provider's capability table.
//
// loggedIn says whether the session is authenticated. wolfPKCS11 2.2 (the TPM
// token, label "wolfPKCS11") crashes with a NULL dereference on
// C_GetAttributeValue(CKA_EC_PARAMS / CKA_EC_POINT) of a TPM EC key, public
// or private, before login (seen on swtpm); there an EC key is reported as
// KeyType "ec-hidden" (curve shown after login) without reading those.
func (s *Session) listKeysOnToken(label string, loggedIn bool) []KeyInfo {
	keys := s.listRSAKeysOnToken(label)
	seen := map[string]bool{}
	for i := range keys {
		keys[i].KeyType = "rsa"
		seen[string(keys[i].ID)] = true
	}
	// Public-key objects first: their attributes are always readable, and
	// wolfPKCS11 2.2 crashes (NULL dereference) on C_GetAttributeValue
	// (CKA_EC_PARAMS) of a TPM EC private key before login. A private key is
	// only inspected when it has no public object with the same CKA_ID.
	for _, class := range []uintptr{CKO_PUBLIC_KEY, CKO_PRIVATE_KEY} {
		objs, err := s.findTyped(class, 0, true, nil)
		if err != nil {
			continue
		}
		for _, obj := range objs {
			ktB, err := s.attributeValue(obj, CKA_KEY_TYPE)
			if err != nil {
				continue
			}
			kt, ok := decodeULong(ktB)
			if !ok || kt == CKK_RSA {
				continue
			}
			id, _ := s.attributeValue(obj, CKA_ID)
			if seen[string(id)] {
				continue
			}
			seen[string(id)] = true
			if kt == CKK_EC && !loggedIn && ecAttrsCrashPreLogin(label) {
				lbl, _ := s.attributeValue(obj, CKA_LABEL)
				keys = append(keys, KeyInfo{TokenLabel: label, Label: string(lbl), ID: id, CKKeyType: kt, KeyType: KeyTypeECHidden})
				continue
			}
			keys = append(keys, s.nonRSAKeyInfo(label, obj, kt, id))
		}
	}
	for i := range keys {
		keys[i].Attrs = s.keyAttrs(label, keys[i].ID, loggedIn)
	}
	return keys
}

// keyAttrs reads the protection attributes (KeyAttrs) of the key with CKA_ID
// id: from its private-key object when that is visible, CKA_LOCAL also from
// its public-key object. On the wolfPKCS11 TPM token before login only the
// public object is read (see ecAttrsCrashPreLogin; its private objects are
// hidden then anyway). Best-effort: unreadable attributes stay nil.
func (s *Session) keyAttrs(label string, id []byte, loggedIn bool) KeyAttrs {
	var a KeyAttrs
	if len(id) == 0 {
		return a
	}
	read := func(obj Object, typ uintptr) *bool {
		v, err := s.attributeValue(obj, typ)
		if err != nil {
			return nil
		}
		return decodeBool(v)
	}
	if loggedIn || !ecAttrsCrashPreLogin(label) {
		if objs, err := s.findTyped(CKO_PRIVATE_KEY, 0, true, id); err == nil && len(objs) > 0 {
			o := objs[0]
			a.Local = read(o, CKA_LOCAL)
			a.Sensitive = read(o, CKA_SENSITIVE)
			a.NeverExtractable = read(o, CKA_NEVER_EXTRACTABLE)
			a.Extractable = read(o, CKA_EXTRACTABLE)
			a.AlwaysAuthenticate = read(o, CKA_ALWAYS_AUTHENTICATE)
		}
	}
	if a.Local == nil {
		if objs, err := s.findTyped(CKO_PUBLIC_KEY, 0, true, id); err == nil && len(objs) > 0 {
			a.Local = read(objs[0], CKA_LOCAL)
		}
	}
	return a
}

// ecAttrsCrashPreLogin reports whether reading EC attributes before login
// is unsafe on this token: wolfPKCS11's TPM slot.
func ecAttrsCrashPreLogin(tokenLabel string) bool {
	return strings.EqualFold(strings.TrimSpace(tokenLabel), "wolfPKCS11")
}

// nonRSAKeyInfo classifies a non-RSA key object.
func (s *Session) nonRSAKeyInfo(label string, obj Object, kt uintptr, id []byte) KeyInfo {
	lbl, _ := s.attributeValue(obj, CKA_LABEL)
	ki := KeyInfo{TokenLabel: label, Label: string(lbl), ID: id, CKKeyType: kt, KeyType: "unknown"}
	switch kt {
	case CKK_EC, CKK_EC_EDWARDS, CKK_EC_MONTGOMERY:
	default:
		return ki
	}
	info := ParseECParams(s.ecParams(obj, id))
	switch kt {
	case CKK_EC_EDWARDS:
		if info.KeyType != "ed25519" && info.KeyType != "ed448" {
			info = ECParamsInfo{KeyType: "ed25519", Name: "Ed25519", Bits: 256}
		}
	case CKK_EC_MONTGOMERY:
		if info.KeyType != "x25519" && info.KeyType != "x448" {
			info = ECParamsInfo{KeyType: "x25519", Name: "X25519", Bits: 256}
		}
	}
	ki.KeyType, ki.Bits = info.KeyType, info.Bits
	if info.KeyType == "ec" {
		ki.Curve = info.OID
		if ki.Curve == "" {
			ki.Curve = info.Name
		}
	}
	if c, ok := CurveByKeyType(info.KeyType); ok {
		if pt, err := s.ecPoint(c, obj, id); err == nil {
			if der, err := ECSPKI(c, pt); err == nil {
				ki.PublicKeyDER = der
				ki.Fingerprint = hybrid.Fingerprint(der)
			}
		}
	}
	return ki
}

// ecParams reads CKA_EC_PARAMS from the public-key object with obj's CKA_ID
// when there is one (see listKeysOnToken for why private objects come last),
// else from obj itself.
func (s *Session) ecParams(obj Object, id []byte) []byte {
	var cands []Object
	if len(id) > 0 {
		cands, _ = s.findTyped(CKO_PUBLIC_KEY, 0, true, id)
	}
	for _, o := range append(cands, obj) {
		if v, err := s.attributeValue(o, CKA_EC_PARAMS); err == nil && len(v) > 0 {
			return v
		}
	}
	return nil
}

// ecPoint reads the public point of the EC key with CKA_ID id: CKA_EC_POINT
// of the public-key object (where the spec puts it), else of obj itself
// (some tokens expose it on the private key too).
func (s *Session) ecPoint(c Curve, obj Object, id []byte) ([]byte, error) {
	var cands []Object
	if len(id) > 0 {
		cands, _ = s.findTyped(CKO_PUBLIC_KEY, CKK_EC, false, id)
	}
	cands = append(cands, obj)
	var lastErr error = errNoECPoint
	for _, o := range cands {
		v, err := s.attributeValue(o, CKA_EC_POINT)
		if err != nil || len(v) == 0 {
			continue
		}
		pt, err := ParseECPoint(v, c)
		if err != nil {
			lastErr = err
			continue
		}
		return pt, nil
	}
	return nil, lastErr
}

// FindECPrivateKey returns the EC private key object with CKA_ID id.
func (s *Session) FindECPrivateKey(id []byte) (Object, error) {
	objs, err := s.findTyped(CKO_PRIVATE_KEY, CKK_EC, false, id)
	if err != nil {
		return 0, err
	}
	if len(objs) == 0 {
		return 0, fmt.Errorf("no EC private key found for id %x", id)
	}
	return objs[0], nil
}

// KeyByID returns the classified key (any type) with CKA_ID id on the
// session's token. Call it on a logged-in session (EC curves on the TPM
// token are only read after login).
func (s *Session) KeyByID(tokenLabel string, id []byte) (KeyInfo, error) {
	for _, k := range s.listKeysOnToken(tokenLabel, true) {
		if string(k.ID) == string(id) {
			return k, nil
		}
	}
	return KeyInfo{}, fmt.Errorf("no key found for id %x on token %q", id, tokenLabel)
}

// KeysOnToken returns every classified key on the session's token, as
// KeyByID sees them (call it on a logged-in session).
func (s *Session) KeysOnToken(tokenLabel string) []KeyInfo {
	return s.listKeysOnToken(tokenLabel, true)
}

// KeyClassByID returns the CKA_KEY_TYPE (CKK_*) of the key with CKA_ID id,
// read from its private-key object (any key type) or, when no private
// object with that id is visible, from its public-key object. found is false
// when no key object with that id is visible at all. EnrollKey uses it when
// the listing (KeyByID) cannot classify the key, so the enrol path never
// guesses a type (rc2 blocker: an EC key id was searched for as RSA).
func (s *Session) KeyClassByID(id []byte) (ckk uintptr, found bool) {
	if len(id) == 0 {
		return 0, false
	}
	for _, class := range []uintptr{CKO_PRIVATE_KEY, CKO_PUBLIC_KEY} {
		objs, err := s.findTyped(class, 0, true, id)
		if err != nil {
			continue
		}
		for _, obj := range objs {
			b, err := s.attributeValue(obj, CKA_KEY_TYPE)
			if err != nil {
				continue
			}
			if kt, ok := decodeULong(b); ok {
				return kt, true
			}
		}
	}
	return 0, false
}

// ECPublicKeyByID reads the curve and public point of the EC key with
// CKA_ID id and returns them with the key's SubjectPublicKeyInfo DER. The
// curve must be one of Curves.
func (s *Session) ECPublicKeyByID(id []byte) (Curve, []byte, []byte, error) {
	var obj Object
	found := false
	for _, class := range []uintptr{CKO_PUBLIC_KEY, CKO_PRIVATE_KEY} {
		objs, err := s.findTyped(class, CKK_EC, false, id)
		if err != nil {
			return Curve{}, nil, nil, err
		}
		if len(objs) > 0 {
			obj, found = objs[0], true
			break
		}
	}
	if !found {
		return Curve{}, nil, nil, fmt.Errorf("no EC key found for id %x", id)
	}
	info := ParseECParams(s.ecParams(obj, id))
	c, ok := CurveByKeyType(info.KeyType)
	if !ok {
		return Curve{}, nil, nil, fmt.Errorf("EC key %x is on an unsupported curve (%s)", id, (KeyInfo{KeyType: info.KeyType, Curve: info.OID}).Describe())
	}
	pt, err := s.ecPoint(c, obj, id)
	if err != nil {
		return Curve{}, nil, nil, err
	}
	der, err := ECSPKI(c, pt)
	if err != nil {
		return Curve{}, nil, nil, err
	}
	return c, pt, der, nil
}

// CheckECKeyProtected verifies that the token does not reveal the private
// scalar of priv: CKA_VALUE must be refused (CKR_ATTRIBUTE_SENSITIVE and
// friends) or empty (wolfPKCS11 TPM keys answer CKR_OK with length 0, item
// 17 swtpm correction). Any bytes mean a software key: ErrECScalarExposed.
func (s *Session) CheckECKeyProtected(priv Object) error {
	v, err := s.attributeValue(priv, CKA_VALUE)
	if err == nil && len(v) > 0 {
		clear(v)
		return ErrECScalarExposed
	}
	return nil
}

// contextLoginIfNeeded performs the context-specific login (C_Login with
// CKU_CONTEXT_SPECIFIC) that a CKA_ALWAYS_AUTHENTICATE key requires for each
// operation (rc2 item 24 F), with the PIN the session logged in with (or the
// protected authentication path). Call it right after the operation's *Init
// (or right before C_DeriveKey, which has no Init). A key without the
// attribute (or whose attribute cannot be read) needs nothing.
func (s *Session) contextLoginIfNeeded(obj Object) error {
	if !alwaysAuthenticate(s.attributeValue(obj, CKA_ALWAYS_AUTHENTICATE)) {
		return nil
	}
	return s.contextLogin()
}

// ECDH computes the ECDH shared secret Z (the x-coordinate, left-padded to
// the curve's field size) between the token's private key priv on curve c
// and the peer's uncompressed point. The derived session object is destroyed
// on every path; a destroy failure is an error (a leaked object eventually
// exhausts the token, as the item 17 probe saw after 8 rounds).
func (s *Session) ECDH(priv Object, c Curve, peer []byte) (z []byte, err error) {
	if _, perr := c.ecdh.NewPublicKey(peer); perr != nil {
		return nil, fmt.Errorf("ECDH: peer point is not a valid %s point: %w", c.Name, perr)
	}
	if err := s.contextLoginIfNeeded(priv); err != nil {
		return nil, err
	}
	obj, rv := s.deriveECDH(priv, peer, 0)
	if rv == CKR_TEMPLATE_INCOMPLETE {
		// Modules such as SoftHSM need CKA_VALUE_LEN for a generic secret.
		// Never sent by default: a TPM may return Z shorter than the field
		// size, and wolfPKCS11 then refuses a larger CKA_VALUE_LEN.
		if err := s.contextLoginIfNeeded(priv); err != nil {
			return nil, err
		}
		obj, rv = s.deriveECDH(priv, peer, c.Size)
	}
	if rv != CKR_OK {
		return nil, ecdhDeriveErr(s.moduleName(), rv)
	}
	defer func() {
		if derr := s.destroyObject(obj); derr != nil {
			clear(z)
			z, err = nil, fmt.Errorf("ECDH: destroy the derived secret: %w", derr)
		}
	}()
	v, gerr := s.attributeValue(obj, CKA_VALUE)
	if gerr != nil {
		return nil, ecdhSensitiveErr(s.moduleName(), gerr)
	}
	defer clear(v)
	out := LeftPad(v, c.Size)
	if len(v) == 0 || out == nil {
		return nil, fmt.Errorf("ECDH: the token returned a %d-byte shared secret for %s (want at most %d)", len(v), c.Name, c.Size)
	}
	return out, nil
}

// ecdhDeriveErr is the error for a failed C_DeriveKey(CKM_ECDH1_DERIVE).
// A template refusal there usually means the module will not create a
// readable (CKA_SENSITIVE=false, CKA_EXTRACTABLE=true) derived secret.
func ecdhDeriveErr(module string, rv CKRV) error {
	switch rv {
	case CKR_TEMPLATE_INCONSISTENT, CKR_ATTRIBUTE_VALUE_INVALID:
		return fmt.Errorf("C_DeriveKey(CKM_ECDH1_DERIVE): %s: the module %s refuses a readable derived secret "+
			"(pqvolt asks for CKA_SENSITIVE=false, CKA_EXTRACTABLE=true); allow non-sensitive derived keys in the "+
			"module's key-derivation policy, or use another key source", rv, module)
	}
	return ckErr("C_DeriveKey(CKM_ECDH1_DERIVE)", rv)
}

// ecdhSensitiveErr is the error when the token derived the ECDH secret but
// will not reveal its CKA_VALUE: the module marked the derived key sensitive
// (wolfPKCS11 makes derived keys inherit CKA_SENSITIVE from the base key;
// some HSMs force derived keys sensitive by policy).
func ecdhSensitiveErr(module string, cause error) error {
	return fmt.Errorf("ECDH: the module %s derived the shared secret but marked it CKA_SENSITIVE (or not extractable), "+
		"so pqvolt cannot read it: change the module's setting that makes derived keys sensitive (wolfPKCS11: derived "+
		"keys inherit CKA_SENSITIVE from the private key; HSMs: the key-derivation / \"derived keys always sensitive\" "+
		"policy), or use an RSA key on this token: %w", module, cause)
}

// GenerateECKeyPair creates an ECDH key pair on curve c on the token
// (C_GenerateKeyPair, CKM_EC_KEY_PAIR_GEN) with the ecKeyPairTemplates
// (tpm: the wolfPKCS11 TPM recipe), then checks the private key is
// hardware-protected (CheckECKeyProtected); if not, both objects are
// destroyed and ErrECScalarExposed returned. The session must be RW and
// logged in. Returns the private key handle.
func (s *Session) GenerateECKeyPair(label string, id []byte, c Curve, tpm bool) (Object, error) {
	pub, priv, rv := s.generateECKeyPair(label, id, c.ECParams(), tpm)
	if rv != CKR_OK {
		switch rv {
		case CKR_FUNCTION_NOT_SUPPORTED:
			return 0, fmt.Errorf("C_GenerateKeyPair(%s): %s: this token does not support on-card key generation via PKCS#11", c.Name, rv)
		case CKR_MECHANISM_INVALID, CKR_ATTRIBUTE_VALUE_INVALID, CKR_KEY_SIZE_RANGE, CKR_MECHANISM_PARAM_INVALID:
			return 0, fmt.Errorf("C_GenerateKeyPair(%s): %s: the token does not support EC %s keys", c.Name, rv, c.Name)
		}
		return 0, fmt.Errorf("C_GenerateKeyPair(%s): %s", c.Name, rv)
	}
	if err := s.CheckECKeyProtected(priv); err != nil {
		return 0, discardExposedKey(err, s.destroyObject, priv, pub)
	}
	return priv, nil
}

// discardExposedKey destroys the objects of a refused key pair and returns
// cause, joined with any C_DestroyObject failure: the key that could not be
// removed may still be on the token (and is extractable).
func discardExposedKey(cause error, destroy func(Object) error, objs ...Object) error {
	var errs []error
	for _, o := range objs {
		if err := destroy(o); err != nil {
			errs = append(errs, fmt.Errorf("object %d: %w", o, err))
		}
	}
	if len(errs) == 0 {
		return cause
	}
	return fmt.Errorf("%w; removing the refused key failed, so it may still be on the token (delete it with the token's tool): %w",
		cause, errors.Join(errs...))
}
