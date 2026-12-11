package mobile

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/iluxav/nvolt/internal/vault"
)

// Symbolic links in a cloned repo (review 25.4 C-H1, C-M1, C-L1). A repo is
// written by anyone with push access, so it must not be able to point the
// app's reads or writes outside its own clone: through a link to the app's
// data directory (trust store, repos.json, signing seeds) or to another
// repo's clone. Vault areas (the whole org vault, a project vault's .nvolt/)
// must hold no link at all, and every path Sync writes is checked component
// by component (no link, no "..", no ".git").

// errLink is the error of a link found in a clone.
var errLink = errors.New("symbolic link in the repository")

func linkErr(rel string) error {
	return fmt.Errorf("%w: %s is a symbolic link; pqvolt refuses vault repos with links (they could point outside the clone): remove it from the repository", errLink, rel)
}

// checkNoLinks refuses a symbolic link anywhere under root (not .git/),
// reporting its path relative to dir.
func checkNoLinks(dir, root string) error {
	fi, err := os.Lstat(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	rel := func(p string) string {
		r, err := filepath.Rel(dir, p)
		if err != nil {
			return p
		}
		return filepath.ToSlash(r)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return linkErr(rel(root))
	}
	if !fi.IsDir() {
		return nil
	}
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == ".git" && filepath.Dir(p) == dir {
			return filepath.SkipDir
		}
		if d.Type()&os.ModeSymlink != 0 {
			return linkErr(rel(p))
		}
		return nil
	})
}

// checkVaultArea refuses links in the vault area of the clone at dir: the
// whole worktree of an org vault, .nvolt/ of a project vault (a code repo
// may hold links elsewhere; Sync still checks every path it writes).
func checkVaultArea(dir string) error {
	nv := filepath.Join(dir, vault.NvoltDir)
	if fi, err := os.Lstat(nv); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return linkErr(vault.NvoltDir)
	}
	if detectKind(dir) == kindProject {
		return checkNoLinks(dir, nv)
	}
	return checkNoLinks(dir, dir)
}

// checkRepoPath validates a slash-separated path from a remote commit: no
// empty, ".", ".." or ".git" component (any case), no backslash or control
// character. Errors name the path (quoted).
func checkRepoPath(p string) error {
	bad := func() error { return fmt.Errorf("the remote commit has an invalid path %q: refused", p) }
	if p == "" || strings.HasPrefix(p, "/") || strings.ContainsRune(p, '\\') {
		return bad()
	}
	for _, r := range p {
		if unicode.IsControl(r) {
			return bad()
		}
	}
	for _, c := range strings.Split(p, "/") {
		if c == "" || c == "." || c == ".." || strings.EqualFold(c, ".git") {
			return bad()
		}
	}
	return nil
}

// safeRepoPath returns the absolute path of the repo path p in the clone at
// dir after checking p (checkRepoPath) and that no existing component of it
// below dir is a symbolic link, so a write or remove there stays inside the
// clone.
func safeRepoPath(dir, p string) (string, error) {
	if err := checkRepoPath(p); err != nil {
		return "", err
	}
	cur := dir
	for _, c := range strings.Split(p, "/") {
		cur = filepath.Join(cur, c)
		fi, err := os.Lstat(cur)
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil {
			return "", err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			r, _ := filepath.Rel(dir, cur)
			return "", linkErr(filepath.ToSlash(r))
		}
	}
	return filepath.Join(dir, filepath.FromSlash(p)), nil
}
