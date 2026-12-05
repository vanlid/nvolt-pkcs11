package keyprovider

import (
	"errors"

	"github.com/iluxav/nvolt/pkg/types"
)

// Key material removal for `pqvolt machine forget` (rc2 item 26), the parts
// every build has. The token part is ForgetTokenObjects (forget_pkcs11.go,
// stub in forget_stub.go); the keychain part is in forget_darwin.go /
// forget_other.go.

// TokenForget names what `machine forget` destroys on one PKCS#11 token.
type TokenForget struct {
	// Src is the key source that reaches the token: Module, URI (its token=
	// label; its id= only matters when KeyID is set) and PinMode.
	Src types.KeySource
	// KeyID is the CKA_ID of the machine's key pair (private and public
	// half); nil to destroy no key pair.
	KeyID []byte
	// KeySPKI is the machine's public key (SubjectPublicKeyInfo DER). The key
	// pair is destroyed only when the token's key with KeyID has exactly this
	// public key, so a reused id on the token is never hit.
	KeySPKI []byte
	// SealLabels are labels of tpm-sealer AES keys (nvolt-pq-seal-<id>,
	// and its ".old" rotation copy) to destroy if present.
	SealLabels []string
}

// TokenForgetResult says what ForgetTokenObjects found and destroyed.
type TokenForgetResult struct {
	KeyObjects int      // key pair objects destroyed (private + public)
	KeyMissing bool     // no key object with KeyID was on the token
	SealKeys   []string // seal key labels destroyed
	SealAbsent []string // seal key labels that were not on the token
}

// ErrPIVUntouched is returned by ForgetTokenObjects for a PIV card or
// YubiKey: pqvolt never destroys anything there (the owner manages the slots;
// firmware before 5.7 cannot delete a key anyway).
var ErrPIVUntouched = errors.New("this token is a PIV card or YubiKey: pqvolt never deletes anything on it (the slot is untouched)")

// SealKeyLabels returns the token labels of machineID's tpm sealing key and
// of its previous key during a rotation (<label>.old).
func SealKeyLabels(machineID string) (current, old string) {
	l := tpmSealKeyLabel(machineID)
	return l, l + tpmSealKeyOldSuffix
}
