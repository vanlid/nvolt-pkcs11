package selfupdate

import (
	"fmt"
	"sort"
)

// FollowChannel is the channel a binary of version current follows: flag
// when set (--channel), else the binary's own channel. Within the release
// family stable and rc are a per-machine choice (stable + "include release
// candidates" = rc); the dev family is dev only. Crossing families is refused.
func FollowChannel(current Version, flag string) (Channel, error) {
	if flag == "" {
		return current.Channel, nil
	}
	c := Channel(flag)
	switch c {
	case Stable, RC, Dev:
	default:
		return "", fmt.Errorf("unknown channel %q (stable, rc or dev)", flag)
	}
	if c.Family() != current.Family() {
		return "", fmt.Errorf("channel %s is in the %s family, this pqvolt (%s) is in the %s family; self-update never crosses families (install the other build with install.sh)",
			c, c.Family(), current, current.Family())
	}
	return c, nil
}

// Allowed reports whether a binary of version current that follows channel
// follow may update to cand: same family, a channel the follow setting takes,
// and strictly newer.
func Allowed(current Version, follow Channel, cand Version) bool {
	if cand.Family() != current.Family() || follow.Family() != current.Family() {
		return false
	}
	switch follow {
	case Stable:
		if cand.Channel != Stable {
			return false
		}
	case RC:
		if cand.Channel != RC && cand.Channel != Stable {
			return false
		}
	case Dev:
		if cand.Channel != Dev {
			return false
		}
	default:
		return false
	}
	return Compare(cand, current) > 0
}

// Ranked returns the allowed candidates, newest first.
func Ranked(current Version, follow Channel, cands []Version) []Version {
	var out []Version
	for _, c := range cands {
		if Allowed(current, follow, c) {
			out = append(out, c)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return Compare(out[i], out[j]) > 0 })
	return out
}

// Pick returns the newest allowed candidate, if any.
func Pick(current Version, follow Channel, cands []Version) (Version, bool) {
	r := Ranked(current, follow, cands)
	if len(r) == 0 {
		return Version{}, false
	}
	return r[0], true
}
