package keyprovider

import (
	"errors"

	"github.com/iluxav/nvolt/pkg/types"
)

// What to do when a hardware pq sealer cannot be used. The software sealer
// is keyed from ~/.nvolt/private_key.pem, which only software-key machines
// have; a PKCS#11 machine (TPM via wolfPKCS11, YubiKey PIV via OpenSC) keeps
// its key on the token, so it gets suggestPKCS11 instead.
const (
	suggestSoftware = "use `pqvolt machine upgrade --sealer software` instead"
	suggestPKCS11   = "there is no TPM fallback yet (TPM2 seal is not built) and the software sealer " +
		"needs ~/.nvolt/private_key.pem, which a PKCS#11 machine does not have: this machine stays v1 " +
		"— keep the vault policy at v1 — or use a YubiKey (`pqvolt machine upgrade --sealer fido2`) " +
		"or another machine"
)

// fallbackError is a sealer that cannot be used here: reason, then the
// fallback that fits the machine's key source (software unless pkcs11).
type fallbackError struct {
	reason string
	pkcs11 bool
	// unsupported: the token cannot do what the sealer needs (AES key
	// generation or AES-GCM), as opposed to e.g. a foreign key under our
	// label (rc2 item 24 E: --sealer auto then picks another sealer).
	unsupported bool
}

func (e *fallbackError) Error() string {
	if e.pkcs11 {
		return e.reason + "; " + suggestPKCS11
	}
	return e.reason + "; " + suggestSoftware
}

// pkcs11Fallback is a fallbackError for a sealer that only exists on
// PKCS#11 machines (tpm).
func pkcs11Fallback(reason string) error { return &fallbackError{reason: reason, pkcs11: true} }

// tokenUnsupported is pkcs11Fallback for a token that lacks AES / AES-GCM.
func tokenUnsupported(reason string) error {
	return &fallbackError{reason: reason, pkcs11: true, unsupported: true}
}

// TokenSealUnsupportedError is the error a token sealer returns when the
// token cannot hold an AES key or do AES-GCM (exported for tests of callers).
func TokenSealUnsupportedError(reason string) error { return tokenUnsupported(reason) }

// IsTokenSealUnsupported reports whether err says the token cannot hold an
// AES sealing key or do AES-GCM (rc2 item 24 E).
func IsTokenSealUnsupported(err error) bool {
	var fe *fallbackError
	return errors.As(err, &fe) && fe.unsupported
}

// withKeySourceFallback returns err with the PKCS#11 suggestion when err is
// a *fallbackError itself (not wrapped, so no context is dropped) and src is
// a PKCS#11 key source. It returns a copy: err may be a shared package
// variable. Any other err is returned unchanged.
func withKeySourceFallback(err error, src *types.KeySource) error {
	fe, ok := err.(*fallbackError)
	if src == nil || src.Source != sourcePKCS11 || !ok || fe.pkcs11 {
		return err
	}
	return &fallbackError{reason: fe.reason, pkcs11: true, unsupported: fe.unsupported}
}
