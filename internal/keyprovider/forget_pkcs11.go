//go:build pkcs11 || tpm_static

package keyprovider

import (
	"bytes"
	"crypto/x509"
	"fmt"

	"github.com/iluxav/nvolt/internal/pkcs11"
)

// ForgetTokenObjects destroys t's key pair and seal keys on its token via
// C_DestroyObject (rc2 item 26), then checks they are gone.
//
// It logs in like every other use of the token (the shared session, PIN per
// t.Src.PinMode) and holds the cross-process token store lock while it
// destroys (re-entrant: the built-in module already holds it from Open to
// Close). A PIV card or YubiKey (IsPIVToken, checked again here with the
// token's manufacturer and model) is refused with ErrPIVUntouched before
// anything is looked up. The key pair is destroyed only when its public key
// is t.KeySPKI; a missing key or seal key is reported, not an error.
func ForgetTokenObjects(t TokenForget) (TokenForgetResult, error) {
	var res TokenForgetResult
	token, _, err := parsePKCS11URI(t.Src.URI)
	if err != nil {
		return res, err
	}
	if IsPIVToken(t.Src.Module, pkcs11.TokenIdentity{Label: token}) {
		return res, ErrPIVUntouched
	}
	unlock, err := pkcs11.LockTokenStore()
	if err != nil {
		return res, err
	}
	defer unlock()
	src := t.Src
	sess, release, err := acquireToken(&src)
	if err != nil {
		return res, err
	}
	defer func() { _ = release() }()
	if id, err := sess.Identity(); err == nil && IsPIVToken(t.Src.Module, id) {
		return res, ErrPIVUntouched
	}
	rw, err := sess.OpenSiblingRW()
	if err != nil {
		return res, fmt.Errorf("open a read-write session on token %q: %w", token, err)
	}
	defer func() { _ = rw.Close() }()

	if len(t.KeyID) > 0 {
		spki, kerr := tokenKeySPKI(sess, token, t.KeyID)
		switch {
		case kerr != nil:
			if n, cerr := rw.CountKeyObjectsByID(t.KeyID); cerr != nil || n > 0 {
				return res, fmt.Errorf("cannot read the key with id %x on token %q, so it is not destroyed: %v", t.KeyID, token, kerr)
			}
			res.KeyMissing = true
		case len(t.KeySPKI) == 0 || len(spki) == 0:
			return res, fmt.Errorf("cannot compare the key with id %x on token %q with the machine's public key, so it is not destroyed", t.KeyID, token)
		case !bytes.Equal(spki, t.KeySPKI):
			return res, fmt.Errorf("the key with id %x on token %q is not this machine's key (another public key); not destroyed", t.KeyID, token)
		default:
			n, err := rw.DestroyKeyObjectsByID(t.KeyID)
			res.KeyObjects = n
			if err != nil {
				return res, fmt.Errorf("destroy key id %x on token %q: %w", t.KeyID, token, err)
			}
			if left, err := rw.CountKeyObjectsByID(t.KeyID); err != nil || left != 0 {
				return res, fmt.Errorf("key id %x on token %q: %d object(s) still there after C_DestroyObject (%v)", t.KeyID, token, left, err)
			}
		}
	}

	for _, label := range t.SealLabels {
		obj, found, err := rw.FindSecretKey(label)
		if err != nil {
			return res, fmt.Errorf("find seal key %q on token %q: %w", label, token, err)
		}
		if !found {
			res.SealAbsent = append(res.SealAbsent, label)
			continue
		}
		if err := rw.DestroyObject(obj); err != nil {
			return res, fmt.Errorf("destroy seal key %q on token %q: %w", label, token, err)
		}
		if _, still, err := rw.FindSecretKey(label); err != nil || still {
			return res, fmt.Errorf("seal key %q on token %q is still there after C_DestroyObject (%v)", label, token, err)
		}
		res.SealKeys = append(res.SealKeys, label)
	}
	return res, nil
}

// tokenKeySPKI returns the SubjectPublicKeyInfo of the key with CKA_ID id on
// a logged-in session: the listing's for EC keys, built from the public half
// for RSA (the listing leaves it empty there).
func tokenKeySPKI(sess *pkcs11.Session, token string, id []byte) ([]byte, error) {
	ki, err := sess.KeyByID(token, id)
	if err != nil {
		return nil, err
	}
	if len(ki.PublicKeyDER) > 0 {
		return ki.PublicKeyDER, nil
	}
	if ki.KeyType != "" && ki.KeyType != "rsa" {
		return nil, nil
	}
	pub, err := sess.RSAPublicKeyByID(id)
	if err != nil {
		return nil, err
	}
	return x509.MarshalPKIXPublicKey(pub)
}
