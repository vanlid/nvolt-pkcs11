package release

import "fmt"

// ParseChannelSetting checks a channel setting (release family only).
func ParseChannelSetting(s string) (Channel, error) {
	switch Channel(s) {
	case Stable, RC:
		return Channel(s), nil
	}
	return "", fmt.Errorf("unknown channel %q: stable or rc (dev builds are installed as pqvolt-dev and follow dev)", s)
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
