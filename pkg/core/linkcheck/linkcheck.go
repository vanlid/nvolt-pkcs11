// Package linkcheck finds symbolic links in a vault area. A vault repo is
// written by anyone with push access; a link in it could point pqvolt's
// reads or writes outside the clone (another vault, the trust store,
// ~/.nvolt), so the CLI (internal/git, internal/vault) and the apps
// (pkg/mobile) refuse vault areas that hold one. Pure Go, standard library
// only.
package linkcheck

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// FirstLink walks root and returns the path (slash-separated, relative to
// rel) of the first symbolic link found, or "" when there is none. root
// itself counts: a root that is a link is reported. A directory named .git
// directly in gitDir is skipped (pass "" to skip none). A root that does not
// exist has no links.
func FirstLink(rel, root, gitDir string) (string, error) {
	name := func(p string) string {
		r, err := filepath.Rel(rel, p)
		if err != nil {
			return filepath.ToSlash(p)
		}
		return filepath.ToSlash(r)
	}
	found := ""
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, os.ErrNotExist) { // gone meanwhile: nothing to follow
				if p == root {
					return filepath.SkipAll
				}
				return nil
			}
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			found = name(p)
			return filepath.SkipAll
		}
		if d.IsDir() && d.Name() == ".git" && gitDir != "" && filepath.Dir(p) == filepath.Clean(gitDir) {
			return filepath.SkipDir
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return found, nil
}

// LinkMode reports whether a git tree entry mode is a symbolic link
// (120000) or a submodule (160000): entries pqvolt refuses in a vault tree
// before checking it out.
func LinkMode(mode string) bool { return mode == "120000" || mode == "160000" }
