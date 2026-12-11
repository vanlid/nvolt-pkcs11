package selfupdate

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Test seams: os.Rename and os.Link.
var (
	rename = os.Rename
	link   = os.Link
)

// replaceFile puts newPath in place of exe. Unix: rename(2) over the old
// file is atomic and allowed while it runs. Windows: a running .exe cannot be
// overwritten or deleted, but it can be renamed, so it is renamed aside
// first (renameAside). goos is a parameter so both paths are tested anywhere.
func replaceFile(newPath, exe, goos string) error {
	if goos == "windows" {
		return renameAside(newPath, exe)
	}
	return rename(newPath, exe)
}

// renameAside: exe -> exe.old (a leftover .old from an earlier update is
// removed first; when that fails because it still runs, a unique .old-<n>
// name is used), then newPath -> exe. When the second rename fails the old
// exe is renamed back.
func renameAside(newPath, exe string) error {
	_, err := renameAsideKeep(newPath, exe)
	return err
}

// renameAsideKeep is renameAside, returning where the old file went.
func renameAsideKeep(newPath, exe string) (string, error) {
	old := exe + ".old"
	if err := os.Remove(old); err != nil && !errors.Is(err, fs.ErrNotExist) {
		old = fmt.Sprintf("%s.old-%d", exe, time.Now().UnixNano())
	}
	if err := rename(exe, old); err != nil {
		return "", fmt.Errorf("moving the running binary aside: %w", err)
	}
	if err := rename(newPath, exe); err != nil {
		if rerr := rename(old, exe); rerr != nil {
			return "", fmt.Errorf("%w; restoring %s from %s also failed: %v (rename it back by hand)", err, exe, old, rerr)
		}
		return "", err
	}
	return old, nil
}

// swap is one file of an update: newPath (verified, in the same directory)
// takes target's place.
type swap struct{ newPath, target string }

// replaceAll puts every new file in place, in order, all or nothing (U16:
// pqvolt and the files the release installed next to it). One file:
// replaceFile. More: each target is kept first (Unix: a hard link to a
// hidden backup name, so the target name never disappears; Windows: the
// renameAside .old), then replaced; when a later one fails, the ones already
// replaced are put back from their backups, newest first. On success the
// Unix backups are removed; the Windows .old files stay until CleanupOld
// (one may still run).
func replaceAll(items []swap, goos string) error {
	if len(items) == 1 {
		return replaceFile(items[0].newPath, items[0].target, goos)
	}
	type kept struct{ target, backup string }
	var done []kept
	for _, it := range items {
		var backup string
		var err error
		if goos == "windows" {
			backup, err = renameAsideKeep(it.newPath, it.target)
		} else {
			backup, err = linkSwap(it.newPath, it.target)
		}
		if err != nil {
			err = fmt.Errorf("replacing %s: %w", it.target, err)
			restored := true
			for i := len(done) - 1; i >= 0; i-- {
				if rerr := rename(done[i].backup, done[i].target); rerr != nil {
					restored = false
					err = fmt.Errorf("%w; restoring %s from %s also failed: %v (rename it back by hand)", err, done[i].target, done[i].backup, rerr)
				}
			}
			if len(done) > 0 && restored {
				err = fmt.Errorf("%w (the files already replaced were put back)", err)
			}
			return err
		}
		done = append(done, kept{it.target, backup})
	}
	if goos != "windows" {
		for _, k := range done {
			_ = os.Remove(k.backup)
		}
	}
	return nil
}

// linkSwap (Unix): hard-link target to a hidden backup name, then rename
// newPath over target (atomic). Returns the backup's path.
func linkSwap(newPath, target string) (string, error) {
	dir, base := filepath.Split(target)
	backup := filepath.Join(dir, fmt.Sprintf(".%s.pqvolt-backup-%d", base, time.Now().UnixNano()))
	if err := link(target, backup); err != nil {
		return "", fmt.Errorf("keeping a backup of %s: %w", target, err)
	}
	if err := rename(newPath, target); err != nil {
		_ = os.Remove(backup)
		return "", err
	}
	return backup, nil
}

// CleanupOld removes <exe>.old and <exe>.old-<n> left by an earlier Windows
// update (best effort: one that still runs stays), and those of the other
// name of the pqvolt.exe / nvolt.exe pair (the copy self-update replaces with
// it). On other systems it does nothing: the Unix swap leaves no .old, so
// such a file is the user's own.
func CleanupOld(exe string) { cleanupOld(exe, runtime.GOOS) }

func cleanupOld(exe, goos string) {
	if goos != "windows" {
		return
	}
	dir, base := filepath.Split(exe)
	bases := []string{base}
	if o := windowsAliasOf(base); o != "" {
		bases = append(bases, o)
	}
	ents, err := os.ReadDir(filepath.Clean(dir))
	if err != nil {
		return
	}
	for _, e := range ents {
		n := e.Name()
		for _, b := range bases {
			if strings.EqualFold(n, b+".old") || (len(n) > len(b)+5 && strings.EqualFold(n[:len(b)+5], b+".old-")) {
				_ = os.Remove(filepath.Join(dir, n))
			}
		}
	}
}

// windowsAliasOf is the other name of the Windows pqvolt.exe / nvolt.exe
// pair install.sh makes (nvolt.exe is a copy there, not a symlink), or "".
func windowsAliasOf(base string) string {
	switch strings.ToLower(base) {
	case NameRelease + ".exe":
		return NameAlias + ".exe"
	case NameAlias + ".exe":
		return NameRelease + ".exe"
	}
	return ""
}
