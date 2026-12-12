package vault

import (
	"errors"
	"fmt"
	"path/filepath"

	"github.com/iluxav/nvolt/pkg/core/linkcheck"
)

// ErrLink: a vault area holds a symbolic link (review rc1 M8/M9).
var ErrLink = errors.New("symbolic link in the vault")

// CheckVaultLinks refuses a symbolic link in the vault area at vaultPath
// before any command reads or writes it (review rc1 M8, M9; the apps'
// checkVaultArea rule):
//   - an org vault (under ~/.nvolt/orgs): the whole clone, not .git/. The
//     clone's own location is resolved first: a link the user made to it is
//     not repo content;
//   - a project vault (<repo>/.nvolt): .nvolt itself must not be a link, and
//     nothing in it. The code repo around it may hold links.
//
// A vault writer could otherwise commit wrapped_keys/<env> or secrets/<env>
// as a link to another directory, and push/grant would write there (and
// reads would follow it). The error names the link's path.
func CheckVaultLinks(vaultPath string) error {
	var rel string
	var err error
	if IsGlobalMode(vaultPath) {
		root := vaultPath
		if r, rerr := filepath.EvalSymlinks(root); rerr == nil {
			root = r
		}
		rel, err = linkcheck.FirstLink(root, root, root)
	} else {
		rel, err = linkcheck.FirstLink(filepath.Dir(vaultPath), vaultPath, "")
	}
	if err != nil {
		return fmt.Errorf("failed to check the vault for links: %w", err)
	}
	if rel != "" {
		return fmt.Errorf("%w: %s is a symbolic link; pqvolt refuses vaults with links (they could point outside the vault): remove it from the repository",
			ErrLink, rel)
	}
	return nil
}
