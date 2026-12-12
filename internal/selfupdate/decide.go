package selfupdate

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/iluxav/nvolt/pkg/core/release"
)

// Install names.
const (
	NameRelease = "pqvolt"
	NameAlias   = "nvolt" // install.sh's alias of pqvolt
	NameDev     = "pqvolt-dev"
)

// FamilyOf is the family of a binary installed at path (its base name, .exe
// dropped, case-insensitive): pqvolt and nvolt = release, pqvolt-dev = dev.
// Any other name is refused: self-update cannot tell what it should follow.
func FamilyOf(path string) (release.Family, error) {
	name := strings.ToLower(filepath.Base(path))
	name = strings.TrimSuffix(name, ".exe")
	switch name {
	case NameRelease, NameAlias:
		return release.FamilyRelease, nil
	case NameDev:
		return release.FamilyDev, nil
	}
	return "", fmt.Errorf("this binary is installed as %q; self-update needs the name %s (releases) or %s (dev builds), as install.sh installs them",
		filepath.Base(path), NameRelease, NameDev)
}
