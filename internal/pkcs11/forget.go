//go:build pkcs11 || tpm_static

package pkcs11

import "fmt"

// Token object removal for `pqvolt machine forget` (rc2 item 26), on the
// per-loader primitives findTyped and destroyObject, so both loaders share it.

// DestroyKeyObjectsByID destroys every private and public key object of any
// key type (RSA or EC) whose CKA_ID equals id, via C_DestroyObject, and
// returns how many it destroyed. Use a read-write, logged-in session (private
// objects are only visible after login). A destroy failure stops and returns
// the count so far. DeleteKeyByID (the dev command's) only covers RSA.
func (s *Session) DestroyKeyObjectsByID(id []byte) (int, error) {
	if len(id) == 0 {
		return 0, fmt.Errorf("DestroyKeyObjectsByID: empty id")
	}
	n := 0
	for _, class := range []uintptr{CKO_PRIVATE_KEY, CKO_PUBLIC_KEY} {
		objs, err := s.findTyped(class, 0, true, id)
		if err != nil {
			return n, err
		}
		for _, obj := range objs {
			if err := s.destroyObject(obj); err != nil {
				return n, err
			}
			n++
		}
	}
	return n, nil
}

// CountKeyObjectsByID counts the private and public key objects (any key
// type) with CKA_ID id (0 after DestroyKeyObjectsByID).
func (s *Session) CountKeyObjectsByID(id []byte) (int, error) {
	n := 0
	for _, class := range []uintptr{CKO_PRIVATE_KEY, CKO_PUBLIC_KEY} {
		objs, err := s.findTyped(class, 0, true, id)
		if err != nil {
			return n, err
		}
		n += len(objs)
	}
	return n, nil
}

// Identity returns CK_TOKEN_INFO's label, manufacturer, model and flags of
// the session's token.
func (s *Session) Identity() (TokenIdentity, error) { return s.identity() }
