package keyprovider

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/iluxav/nvolt/internal/pkcs11"
	"github.com/iluxav/nvolt/pkg/core/keytype"
)

// ErrNoTokenKey is returned (wrapped, with the token's keys) by EnrollKey
// and Enroll when the token has no key object with the URI's CKA_ID.
var ErrNoTokenKey = errors.New("no key with that id on the token")

// tokenKeyLookup is the part of *pkcs11.Session that classifyTokenKey uses
// (a seam: the classification is tested without a token).
type tokenKeyLookup interface {
	KeyByID(tokenLabel string, id []byte) (pkcs11.KeyInfo, error)
	KeyClassByID(id []byte) (ckk uintptr, found bool)
	ECPublicKeyByID(id []byte) (pkcs11.Curve, []byte, []byte, error)
	KeysOnToken(tokenLabel string) []pkcs11.KeyInfo
}

// classifyTokenKey returns the keytype name and size of the key with CKA_ID
// id, on a logged-in session, for EnrollKey to pick the scheme. It never
// guesses: the listing's classification (KeyByID) first; when the listing
// does not have the key (or only as "curve hidden"), the CKA_KEY_TYPE of the
// private-key object with that id (any type), else of its public-key object,
// and for EC the curve from CKA_EC_PARAMS. No key object with that id at all
// is ErrNoTokenKey, listing the ids the token does have (and the PIV slot
// table on a PIV token). rc2 blocker: an unknown id used to fall through to
// the RSA path and fail with "no RSA private key found" next to an EC key
// `pkcs11 list` marked usable.
func classifyTokenKey(s tokenKeyLookup, module, token string, id []byte) (string, int, error) {
	if ki, err := s.KeyByID(token, id); err == nil && ki.KeyType != pkcs11.KeyTypeECHidden {
		kt := ki.KeyType
		if kt == "" {
			kt = keytype.RSA
		}
		return kt, ki.Bits, nil
	}
	ckk, found := s.KeyClassByID(id)
	if !found {
		return "", 0, noTokenKeyError(s.KeysOnToken(token), module, token, id)
	}
	switch ckk {
	case pkcs11.CKK_RSA:
		return keytype.RSA, 0, nil
	case pkcs11.CKK_EC:
		c, _, _, err := s.ECPublicKeyByID(id)
		if err != nil {
			return "", 0, fmt.Errorf("the token key %x is an EC key, but its curve cannot be read: %w", id, err)
		}
		return c.KeyType, c.Bits, nil
	}
	return "", 0, fmt.Errorf("the token key %x is %s, which pqvolt cannot use (RSA or EC P-256/P-384/P-521 only)",
		id, (pkcs11.KeyInfo{KeyType: "unknown", CKKeyType: ckk}).Describe())
}

// noTokenKeyError explains that token has no key with id: which ids it does
// have (as `pqvolt pkcs11 list` prints them) and, on a PIV token, OpenSC's
// slot-to-id mapping (slot 95 is id 24, not 18).
func noTokenKeyError(keys []pkcs11.KeyInfo, module, token string, id []byte) error {
	var b strings.Builder
	fmt.Fprintf(&b, "no key with id %s on token %q", hex.EncodeToString(id), token)
	piv := IsPIVToken(module, pkcs11.TokenIdentity{Label: token})
	if len(keys) == 0 {
		b.WriteString(" (no key is visible on it after login)")
	} else {
		b.WriteString("; its keys:")
		for _, k := range keys {
			fmt.Fprintf(&b, " id %s (%s", hex.EncodeToString(k.ID), k.Describe())
			if slot := pkcs11.PIVSlotForID(k.ID); piv && slot != "" {
				fmt.Fprintf(&b, ", PIV slot %s", slot)
			}
			b.WriteString(")")
		}
		hint := keys[0]
		for _, k := range keys {
			if k.KeyType == keytype.P256 || k.KeyType == keytype.P384 || k.KeyType == keytype.P521 ||
				((k.KeyType == keytype.RSA || k.KeyType == "") && k.Bits >= 2048) {
				hint = k
				break
			}
		}
		fmt.Fprintf(&b, ". Use the id `pqvolt pkcs11 list` prints, e.g. pkcs11:token=%s;id=%%%s;type=private",
			url.PathEscape(token), hex.EncodeToString(hint.ID))
	}
	if piv {
		b.WriteString(". OpenSC PIV ids are 01-04 for slots 9a/9c/9d/9e and 05-09, 10-24 for retired slots 82-95 (slot 95 = id 24)")
	}
	return noTokenKeyErr(b.String())
}

// noTokenKeyErr is the ErrNoTokenKey error with its explanation.
type noTokenKeyErr string

func (e noTokenKeyErr) Error() string        { return string(e) }
func (e noTokenKeyErr) Is(target error) bool { return target == ErrNoTokenKey }
