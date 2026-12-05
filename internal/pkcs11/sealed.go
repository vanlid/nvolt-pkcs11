//go:build pkcs11 || tpm_static

package pkcs11

import "errors"

// TPM-sealed token key of the built-in module (rc2 item 24 B): PIN change
// and the empty-PIN login (see build/pkcs11/patches/tpm-sealed-key.c).

// ChangePIN changes the user PIN of the token labelled tokenLabel
// (C_SetPIN in its own read-write session; no other session of this module
// may be open). On the built-in module it also changes the SO PIN when that
// is the same PIN (nvolt initializes both with one PIN), so the two stay in
// step; soChanged reports that. Works on any token that allows C_SetPIN. A
// legacy store must be migrated instead (Login with ChooseMigrationPIN), so
// it gets its backup: ChangePIN refuses it.
func (m *Module) ChangePIN(tokenLabel, oldPIN, newPIN string) (soChanged bool, err error) {
	s, err := m.openSession(tokenLabel, true)
	if err != nil {
		return false, err
	}
	defer func() { _ = s.Close() }()
	id, idErr := s.identity()
	if idErr == nil && id.LegacyPINScheme() {
		return false, errors.New("pkcs11: this TPM token store is still on the old PIN scheme; it is migrated (with a backup) at its next login")
	}
	if rv := s.setPINRaw(oldPIN, newPIN); rv != CKR_OK {
		return false, ckErr("C_SetPIN", rv)
	}
	if idErr != nil || id.Model != SealedWolfModel {
		return false, nil
	}
	if rv := s.loginAs(CKU_SO, oldPIN); rv == CKR_OK {
		soChanged = s.setPINRaw(oldPIN, newPIN) == CKR_OK
		_ = s.logoutRaw()
	}
	return soChanged, nil
}

// LegacyPINScheme reports whether the session's token is a store of the
// built-in module still on the legacy PIN scheme.
func (s *Session) LegacyPINScheme() bool {
	id, err := s.identity()
	return err == nil && id.LegacyPINScheme()
}

// loginEmptySealed logs in with the empty PIN on a token of the built-in
// sealed module that was initialized with one (pin_mode none, item 24 B):
// the TPM unseals the token key with the empty authValue, and the session
// then sees the private objects. Any other token: no login (the
// pin_mode none / protected-path convention), as before.
func (s *Session) loginEmptySealed() error {
	id, err := s.identity()
	if err != nil || id.Model != SealedWolfModel || id.Flags&CKF_USER_PIN_INITIALIZED == 0 || id.Flags&CKF_LOGIN_REQUIRED != 0 {
		return nil
	}
	if rv := s.loginAs(CKU_USER, ""); rv != CKR_OK && rv != CKR_USER_ALREADY_LOGGED_IN {
		return ckErr("C_Login (empty PIN)", rv)
	}
	return nil
}
