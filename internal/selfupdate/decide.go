package selfupdate

import (
	"fmt"
	"path/filepath"
	"strings"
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
func FamilyOf(path string) (Family, error) {
	name := strings.ToLower(filepath.Base(path))
	name = strings.TrimSuffix(name, ".exe")
	switch name {
	case NameRelease, NameAlias:
		return FamilyRelease, nil
	case NameDev:
		return FamilyDev, nil
	}
	return "", fmt.Errorf("this binary is installed as %q; self-update needs the name %s (releases) or %s (dev builds), as install.sh installs them",
		filepath.Base(path), NameRelease, NameDev)
}

// ParseChannelSetting checks a channel setting (release family only).
func ParseChannelSetting(s string) (Channel, error) {
	switch Channel(s) {
	case Stable, RC:
		return Channel(s), nil
	}
	return "", fmt.Errorf("unknown channel %q: stable or rc (dev builds are installed as %s and follow dev)", s, NameDev)
}

// Follows reports whether a binary of family fam with channel setting
// setting takes releases of channel c: dev family = dev only; release family
// = stable, plus rc when the setting is rc.
func Follows(fam Family, setting, c Channel) bool {
	switch fam {
	case FamilyDev:
		return c == Dev
	case FamilyRelease:
		return c == Stable || (c == RC && setting == RC)
	}
	return false
}

// Effective is the channel shown for a binary: dev for the dev family, else
// the setting.
func Effective(fam Family, setting Channel) Channel {
	if fam == FamilyDev {
		return Dev
	}
	return setting
}
