package pkcs11

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Pre-migration backup of a legacy token store (rc2 item 24 C).
//
// When the built-in module (TPM-sealed token key, item 24 B) opens a store
// whose PIN is still on the legacy software scheme (written by p11/rc1),
// pqvolt migrates it at the first successful login (legacy.go). Before it
// changes anything it copies the store to <store>.backup-pre-tpmseal-<date>.
// That copy has the OLD, weak protection (offline PIN guessing), so it is
// kept only until the migrated token has opened a vault (the first real
// vault decrypt), then deleted with one line of output, together with the
// item 19 B backup (<store>.backup-wolfpkcs11-2.1-<date>, same old format)
// if there is one. --keep-backup / NVOLT_KEEP_TOKEN_BACKUP=1 keep them.
//
// <store>.tpmseal-pending lists the backup folders to delete, one per line.
// Deleting a folder on an SSD is not guaranteed to erase the data physically.

const (
	migrationInfix   = ".backup-pre-tpmseal-"
	migrationPending = ".tpmseal-pending"
)

// ErrMigrationBackup wraps a failure of the pre-migration backup.
var ErrMigrationBackup = errors.New("pkcs11: could not back up the TPM token store before migrating it")

// migrationBackup copies store to <store>.backup-pre-tpmseal-<date> and
// records it (and an item 19 B backup, if one exists) in the pending file.
func migrationBackup(store string, now time.Time) (string, error) {
	if store == "" {
		return "", fmt.Errorf("%w: WOLFPKCS11_TOKEN_PATH is not set", ErrMigrationBackup)
	}
	store = filepath.Clean(store)
	unlock, err := lockFile(store + ".lock")
	if err != nil {
		return "", fmt.Errorf("%w: lock: %v", ErrMigrationBackup, err)
	}
	defer unlock()
	dest, err := backupStoreAs(store, migrationInfix, now)
	if err != nil {
		return "", fmt.Errorf("%w %s: %v", ErrMigrationBackup, store, err)
	}
	list := []string{dest}
	if b, err := os.ReadFile(store + ".backup-done"); err == nil {
		if first, _, _ := strings.Cut(string(b), "\n"); first != "" {
			if fi, err := os.Stat(first); err == nil && fi.IsDir() {
				list = append(list, first)
			}
		}
	}
	if old, err := os.ReadFile(store + migrationPending); err == nil {
		for _, l := range strings.Split(strings.TrimSpace(string(old)), "\n") {
			if l != "" && l != dest && !contains(list, l) {
				list = append(list, l)
			}
		}
	}
	if err := os.WriteFile(store+migrationPending, []byte(strings.Join(list, "\n")+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("%w: backup made at %s, but: %v", ErrMigrationBackup, dest, err)
	}
	syncDir(filepath.Dir(store))
	return dest, nil
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// MigrationBackupPending reports whether a migrated store still has its
// pre-migration backup(s) waiting for the first vault decrypt.
func MigrationBackupPending() bool {
	store := os.Getenv("WOLFPKCS11_TOKEN_PATH")
	if store == "" {
		return false
	}
	_, err := os.Stat(filepath.Clean(store) + migrationPending)
	return err == nil
}

// FinishMigrationBackup is called after a vault decrypt succeeded with this
// machine's key: it deletes the pending pre-migration backup(s) (keep: leaves
// them and says where) and prints one line. No pending backup: no-op.
func FinishMigrationBackup(keep bool, out io.Writer) error {
	store := os.Getenv("WOLFPKCS11_TOKEN_PATH")
	if store == "" {
		return nil
	}
	return finishMigrationBackupAt(filepath.Clean(store), keep, out)
}

func finishMigrationBackupAt(store string, keep bool, out io.Writer) error {
	data, err := os.ReadFile(store + migrationPending)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var dirs []string
	for _, l := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			if _, err := os.Stat(l); err == nil {
				dirs = append(dirs, l)
			}
		}
	}
	if keep {
		if len(dirs) > 0 {
			fmt.Fprintf(out, "Kept the pre-migration TPM token backup %s (--keep-backup): it has the old, weaker PIN protection, so delete it when you no longer need it.\n", strings.Join(dirs, ", "))
		}
		return os.Remove(store + migrationPending)
	}
	for _, d := range dirs {
		// Only ever delete what this mechanism created next to the store.
		// Clean first: "<store>.backup-x/../.." has the prefix (review rc1 L23).
		if c := filepath.Clean(d); c != d || filepath.Dir(c) != filepath.Dir(store) || !strings.HasPrefix(c, store+".backup-") {
			return fmt.Errorf("refusing to delete %s: not a backup of %s", d, store)
		}
		if err := os.RemoveAll(d); err != nil {
			return fmt.Errorf("delete the pre-migration TPM token backup %s: %w", d, err)
		}
	}
	if err := os.Remove(store + migrationPending); err != nil {
		return err
	}
	if len(dirs) > 0 {
		fmt.Fprintf(out, "Deleted the pre-migration TPM token backup %s (old, weaker PIN protection) now that the migrated token opened the vault (on an SSD the data may remain physically until overwritten).\n", strings.Join(dirs, ", "))
	}
	return nil
}

// ChooseMigrationPIN picks the new token PIN during a migration (after the
// old one was verified and the backup made). It returns the PIN to set
// (oldPIN to keep it) and an optional extra line for the user. nil: keep.
//
// It is consumed by the next login (takeMigrationChooser): a caller that
// wants the migration sets it right before Login (keyprovider does for every
// key-source login, set-pin for its own). A login without one never migrates
// silently: it is refused (ErrLegacyNeedsChooser, review 7).
var ChooseMigrationPIN func(oldPIN string) (newPIN, note string, err error)

// takeMigrationChooser returns ChooseMigrationPIN and clears it.
func takeMigrationChooser() func(string) (string, string, error) {
	migrationMu.Lock()
	defer migrationMu.Unlock()
	c := ChooseMigrationPIN
	ChooseMigrationPIN = nil
	return c
}

// ErrLegacyNeedsChooser: a login on a legacy TPM token store from a command
// that does not run the migration flow (pkcs11 generate/import, dev tools).
var ErrLegacyNeedsChooser = errors.New("this TPM token store is still on the old PIN scheme (p11/rc1) and this command does not migrate it; " +
	"run a pqvolt command that uses this machine's key first (e.g. `pqvolt pull` or `pqvolt run`), or `pqvolt pkcs11 set-pin`, " +
	"which migrate it with a backup and offer a new PIN")

// migrationOut receives the migration lines.
var migrationOut io.Writer = os.Stderr

// Migration describes a store migrated in this process.
type Migration struct {
	Store, Backup string
	PINChanged    bool
	// SOSkipped: the SO PIN is not the user PIN, so it stays on the legacy
	// scheme until the SO changes it.
	SOSkipped bool
}

var (
	migrationMu   sync.Mutex
	lastMigration *Migration
)

// TakeMigration returns (and forgets) the migration this process ran, if any.
func TakeMigration() *Migration {
	migrationMu.Lock()
	defer migrationMu.Unlock()
	m := lastMigration
	lastMigration = nil
	return m
}

// Cross-process lock of nvolt's TPM token store (rc2 item 24 review 3).
// wolfPKCS11 writes the whole store at every C_Finalize (and its store passes
// are last-writer-wins), so two pqvolt processes using the built-in module at
// once overwrite each other's changes: a migration, a new sealing key from a
// rotation. The built-in module holds this lock from Open to Close (C_Finalize
// included); the migration and the rotation take it too. <store>.migrate.lock
// (file lock); re-entrant inside the process.
var (
	storeLockMu    sync.Mutex
	storeLockDepth int
	storeUnlock    func()
)

// LockTokenStore takes the lock of the store named by WOLFPKCS11_TOKEN_PATH
// (a no-op without one) and returns its release.
func LockTokenStore() (func(), error) {
	store := os.Getenv("WOLFPKCS11_TOKEN_PATH")
	if store == "" {
		return func() {}, nil
	}
	storeLockMu.Lock()
	defer storeLockMu.Unlock()
	if storeLockDepth == 0 {
		if err := os.MkdirAll(filepath.Dir(filepath.Clean(store)), 0o700); err != nil {
			return nil, err
		}
		unlock, err := lockFile(filepath.Clean(store) + ".migrate.lock")
		if err != nil {
			return nil, fmt.Errorf("lock the TPM token store: %w", err)
		}
		storeUnlock = unlock
	}
	storeLockDepth++
	var once sync.Once
	return func() {
		once.Do(func() {
			storeLockMu.Lock()
			defer storeLockMu.Unlock()
			if storeLockDepth--; storeLockDepth == 0 && storeUnlock != nil {
				storeUnlock()
				storeUnlock = nil
			}
		})
	}, nil
}

// lockTokenStoreSession is LockTokenStore for a module's Open..Close, with
// one line on stderr when another pqvolt process holds the store for more
// than two seconds.
func lockTokenStoreSession() (func(), error) {
	done := make(chan struct{})
	go func() {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			fmt.Fprintln(tokenStoreNotice, "Waiting for another pqvolt process that is using the TPM token store ...")
		}
	}()
	unlock, err := LockTokenStore()
	close(done)
	return unlock, err
}
