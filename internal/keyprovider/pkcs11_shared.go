//go:build pkcs11 || tpm_static

package keyprovider

import (
	"errors"
	"sync"

	"github.com/iluxav/nvolt/internal/pkcs11"
	"github.com/iluxav/nvolt/pkg/types"
)

// One process holds at most one open, logged-in session per PKCS#11 token,
// shared by the RSA decrypt path (loadPKCS11Decrypter) and the tpm seed
// sealer (NewPKCS11Sealer). A second pkcs11.Open of the same module would
// C_Initialize it twice (CKR_CRYPTOKI_ALREADY_INITIALIZED), and its Close
// would C_Finalize the library under the other user; sharing also means the
// PIN is asked for once per process, whichever of the two opens first (a
// pull loads the decrypter first, `machine upgrade` the sealer).
//
// Each acquireToken returns a release func; the session and module close
// when the last holder releases. Callers use the session one at a time (the
// CLI is sequential).
//
// The registry key is (module, token label). Two different tokens on the
// same module in one process would still Open the module twice; nvolt never
// does that (the decrypter and the sealer both use the machine's one key
// source). Share the Module per path if that ever changes.

type tokenKey struct{ module, token string }

type sharedToken struct {
	m    *pkcs11.Module
	sess *pkcs11.Session
	refs int
}

var (
	tokensMu sync.Mutex
	tokens   = map[tokenKey]*sharedToken{}
)

// acquireToken returns the shared logged-in session on src's token (module
// src.Module, token label from src.URI), opening the module, a session and
// logging in (loginSession with src.PinMode) only if no holder has it open.
func acquireToken(src *types.KeySource) (*pkcs11.Session, func() error, error) {
	sess, release, err := acquireTokenLocked(src)
	if err != nil {
		return nil, nil, err
	}
	// A legacy TPM token store migrated at this login (rc2 item 24 C): let
	// the CLI rotate the pq key, outside tokensMu (the rotation acquires the
	// token again, which only adds a reference now).
	if mig := pkcs11.TakeMigration(); mig != nil && AfterTokenMigration != nil {
		// Under the token store lock (review 3; the built-in module already
		// holds it from Open to Close, this is re-entrant).
		unlock, err := pkcs11.LockTokenStore()
		if err != nil {
			_ = release()
			return nil, nil, err
		}
		AfterTokenMigration(src, mig)
		unlock()
	}
	return sess, release, nil
}

func acquireTokenLocked(src *types.KeySource) (*pkcs11.Session, func() error, error) {
	if src == nil {
		return nil, nil, errors.New("pkcs11: no key source")
	}
	token, _, err := parsePKCS11URI(src.URI)
	if err != nil {
		return nil, nil, err
	}
	k := tokenKey{module: src.Module, token: token}

	tokensMu.Lock()
	defer tokensMu.Unlock()
	t := tokens[k]
	if t == nil {
		m, err := pkcs11.Open(src.Module)
		if err != nil {
			return nil, nil, err
		}
		sess, err := m.OpenSession(token)
		if err != nil {
			_ = m.Close()
			return nil, nil, err
		}
		setMigrationChooser(src.PinMode)
		if err := loginSession(sess, func() (string, error) { return resolvePIN(src.PinMode) }); err != nil {
			_ = sess.Close()
			_ = m.Close()
			return nil, nil, err
		}
		t = &sharedToken{m: m, sess: sess}
		tokens[k] = t
	}
	t.refs++

	var once sync.Once
	release := func() error {
		var err error
		once.Do(func() {
			tokensMu.Lock()
			defer tokensMu.Unlock()
			t.refs--
			if t.refs > 0 {
				return
			}
			delete(tokens, k)
			_ = t.sess.Close()
			err = t.m.Close()
		})
		return err
	}
	return t.sess, release, nil
}
