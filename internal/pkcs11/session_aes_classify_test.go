//go:build pkcs11

package pkcs11

import (
	"errors"
	"testing"
)

// TestAESGCMCallErrClassification: GCM capability rejections are classified
// the same at C_*Init and at the C_Encrypt/C_Decrypt result (a module may
// reject the CK_GCM_PARAMS lazily); a tag mismatch or device error is not a
// capability error. Needs no token.
func TestAESGCMCallErrClassification(t *testing.T) {
	for _, name := range []string{"C_EncryptInit(AES-GCM)", "C_Encrypt", "C_Decrypt"} {
		for _, rv := range []CKRV{CKR_MECHANISM_INVALID, CKR_MECHANISM_PARAM_INVALID, CKR_ARGUMENTS_BAD, CKR_FUNCTION_NOT_SUPPORTED} {
			if err := gcmCallErr(name, rv); !errors.Is(err, ErrMechanismUnsupported) {
				t.Errorf("%s %s: %v not classified as unsupported", name, rv, err)
			}
		}
		for _, rv := range []CKRV{0x40 /* CKR_ENCRYPTED_DATA_INVALID */, 0x30 /* CKR_DEVICE_ERROR */} {
			if err := gcmCallErr(name, rv); errors.Is(err, ErrMechanismUnsupported) {
				t.Errorf("%s %s: %v classified as unsupported", name, rv, err)
			}
		}
	}
}
