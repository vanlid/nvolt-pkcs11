package git

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/iluxav/nvolt/pkg/core/linkcheck"
)

// ErrLink: a vault clone holds a symbolic link (review 25.4 C-H1/C-M1, CLI
// side). A vault repo is written by anyone with push access; a link in it
// could make pqvolt read or write outside the clone (another vault, the
// trust store, ~/.nvolt), so pqvolt refuses to work on such a clone.
var ErrLink = errors.New("symbolic link in the vault repository")

// CheckNoLinks refuses a symbolic link anywhere in the work tree of the
// clone at repoPath (not .git/), naming its path.
func CheckNoLinks(repoPath string) error {
	rel, err := linkcheck.FirstLink(repoPath, repoPath, repoPath)
	if err != nil {
		return err
	}
	if rel != "" {
		return linkError(rel)
	}
	return nil
}

func linkError(rel string) error {
	return fmt.Errorf("%w: %s is a symbolic link; pqvolt refuses vault repositories with links (they could point outside the clone): remove it from the repository",
		ErrLink, rel)
}

// CheckTreeNoLinks refuses a symbolic link or a submodule anywhere in the
// tree of commit rev, read from git's object store (review rc1 M9): checked
// before a pull or a rewrite moves the work tree to rev, so a refused commit
// never reaches the files the other commands read.
func CheckTreeNoLinks(repoPath, rev string) error {
	out, err := gitCmd("-C", repoPath, "ls-tree", "-r", "-z", "--full-tree", rev).Output()
	if err != nil {
		return fmt.Errorf("git ls-tree %s failed: %w", rev, err)
	}
	for _, e := range bytes.Split(out, []byte{0}) {
		if len(e) == 0 {
			continue
		}
		meta, path, ok := bytes.Cut(e, []byte{'\t'})
		if !ok {
			return fmt.Errorf("git ls-tree %s: unexpected output", rev)
		}
		mode, _, _ := bytes.Cut(meta, []byte{' '})
		if linkcheck.LinkMode(string(mode)) {
			kind := "a symbolic link"
			if string(mode) == "160000" {
				kind = "a submodule"
			}
			return fmt.Errorf("%w: %q is %s in the remote commit; pqvolt refuses vault repositories with links or submodules (they could point outside the clone): remove it from the repository",
				ErrLink, string(path), kind)
		}
	}
	return nil
}
