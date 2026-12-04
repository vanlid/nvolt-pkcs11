//go:build pkcs11 || tpm_static

package keyprovider

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/iluxav/nvolt/internal/pkcs11"
	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/types"
)

// NewPKCS11Sealer returns the "tpm" seed sealer for machineID on the token of
// the machine's PKCS#11 key source src (module + token from src.URI). It opens
// the module and a session and logs in once, with the same PIN handling as the
// RSA decrypt path (loginSession). The returned sealer implements io.Closer;
// close it to release the session and module. The AES-128 fallback warning is
// written to os.Stderr.
//
// When the RSA decrypt path already holds a logged-in session on the same
// module, use newPKCS11SealerFromSession instead: a second pkcs11.Open of the
// same module in one process would C_Initialize it twice.
func NewPKCS11Sealer(src *types.KeySource, machineID string) (seal.Sealer, error) {
	if src == nil {
		return nil, errors.New("tpm sealer: no PKCS#11 key source")
	}
	token, _, err := parsePKCS11URI(src.URI)
	if err != nil {
		return nil, err
	}
	m, err := pkcs11.Open(src.Module)
	if err != nil {
		return nil, err
	}
	sess, err := m.OpenSession(token)
	if err != nil {
		_ = m.Close()
		return nil, err
	}
	closeAll := func() error {
		_ = sess.Close()
		return m.Close()
	}
	if err := loginSession(sess, func() (string, error) { return resolvePIN(src.PinMode) }); err != nil {
		_ = closeAll()
		return nil, err
	}
	s, err := newPKCS11SealerFromSession(sess, machineID, os.Stderr)
	if err != nil {
		_ = closeAll()
		return nil, err
	}
	s.closeFn = closeAll
	return s, nil
}

// newPKCS11SealerFromSession builds the tpm sealer on an already-open,
// already-logged-in session (e.g. the RSA decrypt path's), so sealing never
// prompts for the PIN a second time (Review Focus 4). The session may be
// read-only: key generation runs in a sibling RW session that shares the
// login. The caller keeps ownership of sess; the sealer's Close is a no-op.
func newPKCS11SealerFromSession(sess *pkcs11.Session, machineID string, warn io.Writer) (*pkcs11Sealer, error) {
	if sess == nil {
		return nil, errors.New("tpm sealer: no PKCS#11 session")
	}
	return newTokenSealer(sessionAESToken{sess}, machineID, warn)
}

// sessionAESToken adapts *pkcs11.Session to the aesToken seam, mapping the
// package's ErrMechanismUnsupported onto errTokenUnsupported.
type sessionAESToken struct{ sess *pkcs11.Session }

func tokenErr(err error) error {
	if err != nil && errors.Is(err, pkcs11.ErrMechanismUnsupported) {
		return fmt.Errorf("%w: %w", errTokenUnsupported, err)
	}
	return err
}

func (t sessionAESToken) FindSecretKey(label string) (uintptr, bool, error) {
	return t.sess.FindSecretKey(label)
}

// GenerateAESKey generates in a sibling read-write session (the shared session
// may be read-only), then re-finds the key from the shared session so the
// returned handle is valid there.
func (t sessionAESToken) GenerateAESKey(label string, bits int) (uintptr, error) {
	rw, err := t.sess.OpenSiblingRW()
	if err != nil {
		return 0, err
	}
	_, genErr := rw.GenerateAESKey(label, bits)
	_ = rw.Close()
	if genErr != nil {
		return 0, tokenErr(genErr)
	}
	key, found, err := t.sess.FindSecretKey(label)
	if err != nil {
		return 0, err
	}
	if !found {
		return 0, fmt.Errorf("generated AES key %q is not visible to the session", label)
	}
	return key, nil
}

func (t sessionAESToken) VerifySealingKey(key uintptr) error {
	return t.sess.VerifySealingKey(key)
}

func (t sessionAESToken) EncryptAESGCM(key uintptr, iv, aad, pt []byte) ([]byte, error) {
	ct, err := t.sess.EncryptAESGCM(key, iv, aad, pt)
	return ct, tokenErr(err)
}

func (t sessionAESToken) DecryptAESGCM(key uintptr, iv, aad, ct []byte) ([]byte, error) {
	pt, err := t.sess.DecryptAESGCM(key, iv, aad, ct)
	return pt, tokenErr(err)
}
