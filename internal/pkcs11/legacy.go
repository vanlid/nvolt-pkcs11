//go:build pkcs11 || tpm_static

package pkcs11

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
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
	chooser := takeMigrationChooser() // consumed by this login, migrating or not
	if pin == "" {
		return false, nil
	}
	id, err := s.identity()
	if err != nil || (!id.LegacySOPINOnly() && !id.LegacyPINScheme()) {
		return false, nil
	}
	if id.LegacySOPINOnly() && soSkipped(os.Getenv("WOLFPKCS11_TOKEN_PATH")) {
		return false, nil // SO PIN left on the old scheme on purpose
	}
	// One process at a time (review 3): the built-in module holds the token
	// store lock from Open to Close (LockTokenStore in Open), so the state it
	// loaded at C_Initialize is the store's current state and no other
	// pqvolt process writes the store meanwhile. Taken again here
	// (re-entrant) for modules opened without it.
	unlock, err := LockTokenStore()
	if err != nil {
		return true, err
	}
	defer unlock()
	if id.LegacySOPINOnly() {
		s.finishLegacySO(pin)
		return false, nil // the caller logs in with pin as usual
	}
	if !id.LegacyPINScheme() {
		return false, nil
	}
	if chooser == nil {
		return true, ErrLegacyNeedsChooser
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
	if newPIN, note, err = chooser(pin); err != nil {
		_ = s.logoutRaw()
		return true, err
	}
	mig := &Migration{Store: store, Backup: backup, PINChanged: newPIN != pin}

	rwS := &Session{m: s.m, slot: s.slot}
	if err := rwS.reopen(true); err != nil {
		_ = s.logoutRaw()
		return true, fmt.Errorf("%w: %v", ErrLegacyMigration, err)
	}
	rv := rwS.setPINRaw(pin, newPIN)
	_ = rwS.Close()
	if rv != CKR_OK {
		_ = s.logoutRaw()
		return true, fmt.Errorf("%w: %w (the store is unchanged; backup in %s)", ErrLegacyMigration, ckErr("C_SetPIN", rv), backup)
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
			markSOSkipped(store)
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

// finishLegacySO finishes the SO step of a migration whose user step is done
// (the SO flag alone is left): C_Login(SO) with the CURRENT user PIN and
// C_SetPIN(pin, pin), which seals the SO PIN under it. No backup, no PIN
// choice, no pq rotation (those belong to the user step). If the SO PIN is
// not that PIN (it differs, or an interrupted migration changed the user PIN
// first), the SO PIN stays on the old scheme: that is recorded beside the
// store and never retried, so a login never pays for it again. Best effort:
// any failure leaves the store as it is and the caller logs in normally.
func (s *Session) finishLegacySO(pin string) {
	store := os.Getenv("WOLFPKCS11_TOKEN_PATH")
	if soSkipped(store) {
		return
	}
	rw := s.rw
	if err := s.reopen(true); err != nil {
		return
	}
	defer func() { _ = s.reopen(rw) }()
	if rv := s.loginAs(CKU_SO, pin); rv != CKR_OK {
		markSOSkipped(store)
		fmt.Fprintln(migrationOut, "The token's SO PIN is not the user PIN, so it stays on the old PIN scheme until it is changed (C_SetPIN as SO).")
		return
	}
	rv := s.setPINRaw(pin, pin)
	_ = s.logoutRaw()
	if rv == CKR_OK {
		fmt.Fprintln(migrationOut, "Finished the TPM token migration (SO PIN).")
	}
}

// soSkippedSuffix marks a store whose legacy SO PIN is left as it is.
const soSkippedSuffix = ".tpmseal-so-skipped"

func soSkipped(store string) bool {
	if store == "" {
		return false
	}
	_, err := os.Stat(filepath.Clean(store) + soSkippedSuffix)
	return err == nil
}

func markSOSkipped(store string) {
	if store != "" {
		_ = os.WriteFile(filepath.Clean(store)+soSkippedSuffix, []byte("SO PIN differs from the user PIN; left on the legacy scheme\n"), 0o600)
	}
}
