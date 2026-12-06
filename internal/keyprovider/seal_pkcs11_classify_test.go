//go:build pkcs11 || tpm_static

package keyprovider

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/iluxav/nvolt/internal/pkcs11"
)

// TestPKCS11GCMLazyRejectSuggestsSoftware: a token that accepts the GCM
// params at C_EncryptInit but rejects them at C_Encrypt (which the loader now
// classifies as ErrMechanismUnsupported, see pkcs11.gcmCallErr) still yields
// the PKCS#11 "stays v1" suggestion through the real sessionAESToken mapping
// (tokenErr). Needs no token.
func TestPKCS11GCMLazyRejectSuggestsV1(t *testing.T) {
	tok := newFakeAESToken()
	tok.gcmErr = tokenErr(fmt.Errorf("C_Encrypt: CKR_MECHANISM_PARAM_INVALID: %w", pkcs11.ErrMechanismUnsupported))
	s := mustTokenSealer(t, tok, "m1", &bytes.Buffer{})
	_, err := s.Seal(pkcs11TestSeed)
	assertPKCS11Fallback(t, err)
}
