package git

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// ErrLink: a vault clone holds a symbolic link (review 25.4 C-H1/C-M1, CLI
// side). A vault repo is written by anyone with push access; a link in it
// could make pqvolt read or write outside the clone (another vault, the
// trust store, ~/.nvolt), so pqvolt refuses to work on such a clone.
var ErrLink = errors.New("symbolic link in the vault repository")

// CheckNoLinks refuses a symbolic link anywhere in the work tree of the
// clone at repoPath (not .git/), naming its path.
func CheckNoLinks(repoPath string) error {
	return filepath.WalkDir(repoPath, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if d.IsDir() && d.Name() == ".git" && filepath.Dir(p) == filepath.Clean(repoPath) {
			return filepath.SkipDir
		}
		if d.Type()&os.ModeSymlink != 0 {
			rel, rerr := filepath.Rel(repoPath, p)
			if rerr != nil {
				rel = p
			}
			return fmt.Errorf("%w: %s is a symbolic link; pqvolt refuses vault repositories with links (they could point outside the clone): remove it from the repository",
				ErrLink, filepath.ToSlash(rel))
		}
		return nil
	})
}
