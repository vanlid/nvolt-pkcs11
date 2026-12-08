package pkcs11

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/iluxav/nvolt/pkg/core/atomicfile"
)

// syncDir fsyncs a directory so a rename or create in it is durable
// (best effort, a no-op where the OS cannot sync a directory). A variable so
// a test can record the calls.
var syncDir = atomicfile.SyncDir

// One-time backup of the built-in module's token store before wolfPKCS11 2.2
// first touches it (rc2 item 19 B).
//
// wolfPKCS11 2.2 rewrites token-key-encrypted objects (software AES keys such
// as nvolt-pq-seal-<id>, software private keys) in a format 2.1 cannot read:
// objects decoded on C_Login (or during C_Initialize for an empty-PIN token)
// are re-stored with the new AAD binding at C_Finalize. After the first 2.2
// run, rc1 and older pqvolt/nvolt binaries can no longer unseal the PQ seed.
// So before the first open of a >= 2.2 module on a store that 2.1 wrote, the
// store directory (WOLFPKCS11_TOKEN_PATH, which the CLI sets to
// <config>/pkcs11) is copied once to <store>.backup-wolfpkcs11-2.1-<YYYYMMDD>.
//
// State lives next to and inside the store:
//   - <store>/.pqvolt-token-format: written on the first >= 2.2 open (fresh
//     store or after the backup). Present = the store is already 2.2-era. It
//     travels with the folder, so a restored backup is recognisable as 2.1.
//   - <store>.backup-done: written after a successful backup. Present = never
//     back up again (also after the user restored the backup to go back).
//   - <store>.lock: file lock that serialises concurrent pqvolt processes.
//
// A store without the format marker but with files in it, and no
// backup-done marker, is a 2.1-era store. An empty or missing store needs no
// backup. Failure is fatal for the open: the module is not loaded against an
// unbacked 2.1 store.

const (
	tokenFormatMarker = ".pqvolt-token-format"
	tokenFormatValue  = "wolfpkcs11-2.2\n"
)

// ErrTokenStoreBackup wraps every failure of the pre-2.2 backup step.
var ErrTokenStoreBackup = errors.New("pkcs11: could not back up the TPM token store")

// ErrTokenStorePathTooLong: the store path is too long for wolfPKCS11 2.2.
var ErrTokenStorePathTooLong = errors.New("pkcs11: TPM token store path too long for the built-in module")

// maxWolf22StorePath is the longest store path (bytes) on which wolfPKCS11
// 2.2 can commit every record nvolt makes. 2.2 stages each record as
// "<store>/<name>.new" and its batch check compares that staged length against
// the 120-byte final-name buffer (WP11_STORE_MAX_PATH, non-NSS;
// StoreBatchApply in src/internal.c reuses `len`), so a record whose staged
// path reaches 120 bytes fails the commit and the whole store pass is dropped
// without an error: key changes are silently not saved. nvolt's longest
// records are "/wp11_rsakey_priv_<16 hex>_<16 hex>" and the same-length
// ecckey_priv (51 bytes), plus ".new": 120 - 51 - 4 - 1 = 64. (2.1 allowed
// 68: no staging.) Verified on swtpm: a 66-byte store left
// wp11_rsakey_{pub,priv}_*.new behind and committed nothing.
const maxWolf22StorePath = 64

// wolfVersion is a wolfPKCS11 library version; the zero value means unknown.
type wolfVersion struct{ major, minor int }

func (v wolfVersion) known() bool { return v.major != 0 }

func (v wolfVersion) String() string {
	if !v.known() {
		return "unknown"
	}
	return fmt.Sprintf("%d.%d", v.major, v.minor)
}

// rewritesStore reports whether a module of this version rewrites a 2.1 store
// one-way. An unidentified module counts as yes: a needless backup is cheap,
// a missed one is not.
func (v wolfVersion) rewritesStore() bool {
	return !v.known() || v.major > 2 || (v.major == 2 && v.minor >= 2)
}

// wolfInfoDesc is wolfPKCS11's CK_INFO.libraryDescription as stored in the
// module's data: 30 characters, NUL-padded to the field's 32 bytes. The
// libraryVersion {major, minor} (CK_VERSION, two bytes) follows directly in
// every layout (natural and Windows pack(1)), so it can be read from the
// module file before C_Initialize (C_GetInfo needs an initialized library,
// and initializing a 2.2 module is what starts the rewrite).
var wolfInfoDesc = append([]byte("Implementation using wolfCrypt"), 0, 0)

// wolfModuleVersion finds the library version in a wolfPKCS11 module image.
// It returns the zero (unknown) version when there is no CK_INFO copy or the
// copies disagree.
func wolfModuleVersion(img []byte) wolfVersion {
	var found wolfVersion
	for rest := img; ; {
		i := bytes.Index(rest, wolfInfoDesc)
		if i < 0 {
			break
		}
		at := i + len(wolfInfoDesc)
		if at+2 > len(rest) {
			break
		}
		v := wolfVersion{int(rest[at]), int(rest[at+1])}
		if v.major < 1 || v.major > 9 || (found.known() && found != v) {
			return wolfVersion{}
		}
		found = v
		rest = rest[at:]
	}
	return found
}

var (
	// tokenStoreNotice receives the one-line backup notice.
	tokenStoreNotice io.Writer = os.Stderr
	// copyStoreFile copies one file of the store (a test seam for failures).
	copyStoreFile = copyFileExclusive
	// tokenStoreMu serialises the step within the process; the file lock
	// does it across processes.
	tokenStoreMu sync.Mutex
)

// prepareWolfTokenStore runs the backup step for the module about to be
// opened, against the store named by WOLFPKCS11_TOKEN_PATH. Without that
// variable the module uses its own default location, which is not nvolt's
// store, so nothing is done.
func prepareWolfTokenStore(ver wolfVersion) error {
	store := os.Getenv("WOLFPKCS11_TOKEN_PATH")
	if err := checkWolfStorePath(store, ver); err != nil {
		return err
	}
	return prepareWolfTokenStoreAt(store, ver, time.Now(), tokenStoreNotice)
}

// checkWolfStorePath refuses a >= 2.2 module on a store path it cannot
// commit records under (see maxWolf22StorePath).
func checkWolfStorePath(store string, ver wolfVersion) error {
	if store == "" || !ver.rewritesStore() {
		return nil
	}
	if len(store) > maxWolf22StorePath {
		return fmt.Errorf("%w: %s is %d bytes, the wolfPKCS11 2.2 module saves keys only under a path of at most %d bytes "+
			"(a longer one makes it silently drop key changes). Move the folder to a shorter path and point "+
			"NVOLT_CONFIG (the store is <config>/pkcs11) or WOLFPKCS11_TOKEN_PATH at it",
			ErrTokenStorePathTooLong, store, len(store), maxWolf22StorePath)
	}
	return nil
}

// prepareWolfTokenStoreAt is prepareWolfTokenStore with its inputs explicit.
func prepareWolfTokenStoreAt(store string, ver wolfVersion, now time.Time, out io.Writer) error {
	if store == "" || !ver.rewritesStore() {
		return nil
	}
	store = filepath.Clean(store)
	fail := func(err error) error {
		return fmt.Errorf("%w %s before its first use with wolfPKCS11 2.2 (%v); "+
			"the token was not opened. Fix the cause, or copy that folder yourself and "+
			"create the empty file %s to skip this step", ErrTokenStoreBackup, store, err, store+".backup-done")
	}

	tokenStoreMu.Lock()
	defer tokenStoreMu.Unlock()
	parent := filepath.Dir(store)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return fail(err)
	}
	unlock, err := lockFile(store + ".lock")
	if err != nil {
		return fail(fmt.Errorf("lock: %w", err))
	}
	defer unlock()

	marker := filepath.Join(store, tokenFormatMarker)
	if _, err := os.Stat(marker); err == nil {
		return nil // already a 2.2-era store
	}
	writeMarker := func() error {
		if err := os.MkdirAll(store, 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(marker, []byte(tokenFormatValue), 0o600); err != nil {
			return err
		}
		syncDir(store)
		syncDir(parent)
		return nil
	}
	if _, err := os.Stat(store + ".backup-done"); err == nil {
		if err := writeMarker(); err != nil {
			return fail(err)
		}
		return nil
	}
	used, err := storeHasObjects(store)
	if err != nil {
		return fail(err)
	}
	if !used {
		if err := writeMarker(); err != nil {
			return fail(err)
		}
		return nil
	}

	dest, err := backupStore(store, now)
	if err != nil {
		return fail(err)
	}
	if err := os.WriteFile(store+".backup-done", []byte(dest+"\n"+now.Format(time.RFC3339)+"\n"), 0o600); err != nil {
		return fail(fmt.Errorf("backup made at %s, but: %w", dest, err))
	}
	syncDir(parent)
	if err := writeMarker(); err != nil {
		return fail(fmt.Errorf("backup made at %s, but: %w", dest, err))
	}
	fmt.Fprintf(out, "Backed up your TPM token store to %s. wolfPKCS11 2.2 rewrites it, so pqvolt/nvolt rc1 and older cannot use the token afterwards (to go back, restore that folder).\n", dest)
	return nil
}

// storeHasObjects reports whether store exists and holds anything besides
// the format marker.
func storeHasObjects(store string) (bool, error) {
	ents, err := os.ReadDir(store)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for _, e := range ents {
		if e.Name() != tokenFormatMarker {
			return true, nil
		}
	}
	return false, nil
}

// backupStore copies store into a temp dir beside it and renames that to the
// first free <store>.backup-wolfpkcs11-2.1-<date>[-N]. An existing folder is
// never written into.
func backupStore(store string, now time.Time) (string, error) {
	return backupStoreAs(store, ".backup-wolfpkcs11-2.1-", now)
}

// backupStoreAs is backupStore with the name infix (".backup-...-") given.
func backupStoreAs(store, infix string, now time.Time) (string, error) {
	parent, base := filepath.Split(store)
	tmp, err := os.MkdirTemp(parent, "."+base+".backup-tmp-")
	if err != nil {
		return "", err
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.RemoveAll(tmp)
		}
	}()
	dirs := []string{tmp}
	err = filepath.WalkDir(store, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(store, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		dst := filepath.Join(tmp, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case d.IsDir():
			if err := os.Mkdir(dst, 0o700); err != nil {
				return err
			}
			dirs = append(dirs, dst)
			return nil
		case info.Mode().IsRegular():
			return copyStoreFile(p, dst, info.Mode().Perm())
		default:
			return fmt.Errorf("%s: not a regular file or folder", p)
		}
	})
	if err != nil {
		return "", err
	}
	// Make the copied files' directory entries durable before the rename
	// publishes the folder under its final name.
	for _, d := range dirs {
		syncDir(d)
	}
	name := store + infix + now.Format("20060102")
	dest := name
	for n := 2; ; n++ {
		if _, err := os.Lstat(dest); errors.Is(err, fs.ErrNotExist) {
			break
		} else if err != nil {
			return "", err
		}
		if n > 999 {
			return "", fmt.Errorf("no free backup name after %s-999", name)
		}
		dest = fmt.Sprintf("%s-%d", name, n)
	}
	if err := os.Rename(tmp, dest); err != nil {
		return "", err
	}
	syncDir(filepath.Dir(store))
	ok = true
	return dest, nil
}

// copyFileExclusive copies src to a new file dst (never overwriting) and
// syncs it.
func copyFileExclusive(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode|0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
