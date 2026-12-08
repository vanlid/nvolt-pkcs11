//go:build pkcs11 || tpm_static

package keyprovider

import (
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"testing"

	"github.com/iluxav/nvolt/internal/pkcs11"
)

type fakeOAEPOps struct {
	nativeErr error
	rawCalls  int
}

func (f *fakeOAEPOps) DecryptOAEPSHA256(pkcs11.Object, []byte) ([]byte, error) {
	return nil, f.nativeErr
}

func (f *fakeOAEPOps) DecryptRawRSA(pkcs11.Object, []byte) ([]byte, error) {
	f.rawCalls++
	return nil, errors.New("raw failed")
}

// Review 8: a wrong per-use PIN (ErrContextLogin) on the native path must not
// be tried again through the raw path (a second login burns a PIN try); a
// mechanism error still falls back to raw.
func TestSelfTestOAEPNoRawAfterContextLogin(t *testing.T) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeOAEPOps{nativeErr: fmt.Errorf("%w: C_Login: CKR_PIN_INCORRECT", pkcs11.ErrContextLogin)}
	if _, err := selfTestOAEP(f, 1, &k.PublicKey); !errors.Is(err, pkcs11.ErrContextLogin) || f.rawCalls != 0 {
		t.Fatalf("context-login failure: err=%v raw calls=%d, want ErrContextLogin and no raw attempt", err, f.rawCalls)
	}
	f = &fakeOAEPOps{nativeErr: pkcs11.ErrMechanismUnsupported}
	if _, err := selfTestOAEP(f, 1, &k.PublicKey); err == nil || f.rawCalls != 1 {
		t.Fatalf("mechanism unsupported: err=%v raw calls=%d, want the raw fallback tried once", err, f.rawCalls)
	}
}
