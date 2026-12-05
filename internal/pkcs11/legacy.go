//go:build pkcs11 || tpm_static

package pkcs11

import (
	"errors"
	"fmt"
	"os"
	"time"
)

// Legacy token store migration (rc2 item 24 C).
//
// The built-in module (TPM-sealed token key, item 24 B) reports a store
// whose PIN is still on the legacy software scheme (written by p11/rc1:
// Windows unsalted SHA-256, Linux scrypt N=2^10) with
// CKF_USER_PIN_TO_BE_CHANGED / CKF_SO_PIN_TO_BE_CHANGED. Such a store opens
// with the old PIN (the module keeps a minimal legacy check for unmarked
// stores only), and C_SetPIN re-keys it into the sealed scheme and sets the
// marker, which is for correctness only (it never lets the legacy check run
// on a migrated store) and not a security boundary.
//
// Session.Login runs the migration once, at the first successful login:
//  1. C_Login with the PIN on the legacy scheme; a wrong PIN fails as usual
//     and changes nothing;
//  2. back up the store (tokenstore_migrate.go);
//  3. ChooseMigrationPIN (set by the CLI) picks the new PIN: the same one
//     by default (pin_mode env/none never prompt);
//  4. C_SetPIN(old, new) for the user (re-keys every object to a new random
//     key sealed by the TPM under the PIN) and, when the SO PIN is the same
//     PIN (nvolt sets it so), for the SO, so no software verifier is left;
//  5. log in with the new PIN and print one line.
// Every C_SetPIN is one atomic store pass in the module: an interruption
// leaves the old store or the new one, and an unfinished migration runs
// again at the next login.

// ErrLegacyMigration wraps a failed migration step after the PIN was
// verified (the store is unchanged unless the error says otherwise).
var ErrLegacyMigration = errors.New("pkcs11: could not migrate the TPM token store to the TPM-sealed PIN scheme")

// migrateLegacyLogin runs the migration when s's token needs it. done=false:
// not a legacy store, the caller logs in as usual.
func (s *Session) migrateLegacyLogin(pin string) (done bool, err error) {
	if pin == "" {
		return false, nil
	}
	id, err := s.identity()
	if err != nil || !id.LegacyPINScheme() {
		return false, nil
	}
	if rv := s.loginAs(CKU_USER, pin); rv != CKR_OK && rv != CKR_USER_ALREADY_LOGGED_IN {
		return true, ckErr("C_Login", rv)
	}
	store := os.Getenv("WOLFPKCS11_TOKEN_PATH")
	backup, err := migrationBackup(store, time.Now())
	if err != nil {
		_ = s.logoutRaw()
		return true, err
	}
	newPIN, note := pin, ""
	if ChooseMigrationPIN != nil {
		if newPIN, note, err = ChooseMigrationPIN(pin); err != nil {
			_ = s.logoutRaw()
			return true, err
		}
	}
	mig := &Migration{Store: store, Backup: backup, PINChanged: newPIN != pin}

	if id.Flags&CKF_USER_PIN_TO_BE_CHANGED != 0 {
		rw := &Session{m: s.m, slot: s.slot}
		if err := rw.reopen(true); err != nil {
			_ = s.logoutRaw()
			return true, fmt.Errorf("%w: %v", ErrLegacyMigration, err)
		}
		rv := rw.setPINRaw(pin, newPIN)
		_ = rw.Close()
		if rv != CKR_OK {
			_ = s.logoutRaw()
			return true, fmt.Errorf("%w: %w (the store is unchanged; backup in %s)", ErrLegacyMigration, ckErr("C_SetPIN", rv), backup)
		}
	}
	// The SO login needs no user logged in and no read-only session open.
	_ = s.logoutRaw()
	rw := s.rw
	if err := s.reopen(true); err != nil {
		return true, fmt.Errorf("%w: %v", ErrLegacyMigration, err)
	}
	if id.Flags&CKF_SO_PIN_TO_BE_CHANGED != 0 {
		if rv := s.loginAs(CKU_SO, pin); rv == CKR_OK {
			rv = s.setPINRaw(pin, newPIN)
			_ = s.logoutRaw()
			if rv != CKR_OK {
				return true, fmt.Errorf("%w: SO PIN: %w (the user PIN is migrated; run the command again to finish)", ErrLegacyMigration, ckErr("C_SetPIN", rv))
			}
		} else {
			mig.SOSkipped = true
		}
	}
	if err := s.reopen(rw); err != nil {
		return true, err
	}
	if rv := s.loginAs(CKU_USER, newPIN); rv != CKR_OK && rv != CKR_USER_ALREADY_LOGGED_IN {
		return true, ckErr("C_Login (migrated token)", rv)
	}
	s.ctxPIN = append(s.ctxPIN[:0], newPIN...)

	what := "same PIN"
	if mig.PINChanged {
		what = "new PIN"
	}
	fmt.Fprintf(migrationOut, "Migrated the TPM token store to the TPM-checked PIN scheme (%s); backup of the old store: %s (deleted after the first successful vault decrypt; older pqvolt/nvolt versions cannot use the migrated token).\n", what, backup)
	if mig.SOSkipped {
		fmt.Fprintln(migrationOut, "The token's SO PIN differs from the user PIN and stays on the old scheme until it is changed (C_SetPIN as SO).")
	}
	if note != "" {
		fmt.Fprintln(migrationOut, note)
	}
	migrationMu.Lock()
	lastMigration = mig
	migrationMu.Unlock()
	return true, nil
}
