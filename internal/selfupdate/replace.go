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

// replaceFile puts newPath in place of exe. Unix: rename(2) over the old
// file is atomic and allowed while it runs. Windows: a running .exe cannot be
// overwritten or deleted, but it can be renamed, so it is renamed aside
// first (renameAside). goos is a parameter so both paths are tested anywhere.
func replaceFile(newPath, exe, goos string) error {
	if goos == "windows" {
		return renameAside(newPath, exe)
	}
	return os.Rename(newPath, exe)
}

// renameAside: exe -> exe.old (a leftover .old from an earlier update is
// removed first; when that fails because it still runs, a unique .old-<n>
// name is used), then newPath -> exe. When the second rename fails the old
// exe is renamed back.
func renameAside(newPath, exe string) error {
	old := exe + ".old"
	if err := os.Remove(old); err != nil && !errors.Is(err, fs.ErrNotExist) {
		old = fmt.Sprintf("%s.old-%d", exe, time.Now().UnixNano())
	}
	if err := os.Rename(exe, old); err != nil {
		return fmt.Errorf("moving the running binary aside: %w", err)
	}
	if err := os.Rename(newPath, exe); err != nil {
		if rerr := os.Rename(old, exe); rerr != nil {
			return fmt.Errorf("%w; restoring %s from %s also failed: %v (rename it back by hand)", err, exe, old, rerr)
		}
		return err
	}
	return nil
}

// CleanupOld removes <exe>.old and <exe>.old-<n> left by an earlier Windows
// update (best effort: one that still runs stays). On other systems it does
// nothing: the Unix swap leaves no .old, so such a file is the user's own.
func CleanupOld(exe string) { cleanupOld(exe, runtime.GOOS) }

func cleanupOld(exe, goos string) {
	if goos != "windows" {
		return
	}
	dir, base := filepath.Split(exe)
	ents, err := os.ReadDir(filepath.Clean(dir))
	if err != nil {
		return
	}
	for _, e := range ents {
		n := e.Name()
		if n == base+".old" || strings.HasPrefix(n, base+".old-") {
			_ = os.Remove(filepath.Join(dir, n))
		}
	}
}
