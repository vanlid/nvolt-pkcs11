// Package selfupdate implements `pqvolt self-update`: which GitHub release a
// running pqvolt may move to (channels and families, ledger "rc3 item 1"),
// the release.json each release publishes (.github/scripts/release-json.sh),
// the GitHub releases client, the download with sha256 verification and the
// in-place replacement of the running binary.
//
// Rules (the same for the CLI and the apps):
//   - channels stable, rc, dev; families release (stable + rc) and dev
//   - stable -> newer stable (opt-in: include release candidates)
//   - rc     -> newer rc or the matching (or any newer) stable
//   - dev    -> newer dev only
//   - never across families, never a downgrade, never the same version
package selfupdate

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Channel is a release channel.
type Channel string

const (
	Stable Channel = "stable"
	RC     Channel = "rc"
	Dev    Channel = "dev"
)

// Family groups channels that may update into each other. The release family
// (stable + rc) and the dev family never mix: the dev apps have their own app
// ID and signing key, and a dev CLI follows dev builds only.
type Family string

const (
	FamilyRelease Family = "release"
	FamilyDev     Family = "dev"
)

// Family of a channel.
func (c Channel) Family() Family {
	if c == Dev {
		return FamilyDev
	}
	return FamilyRelease
}

// Version is a parsed pqvolt release version, as release.yml computes it:
//
//	v<N>(.<N>)*                       stable (upstream-style, no suffix)
//	v<N>(.<N>)*-p11                   stable
//	v<N>(.<N>)*-rc<M>                 release candidate M
//	v<N>(.<N>)*-dev.<commits>.g<sha>  dev build, <commits> after the base tag
type Version struct {
	raw        string
	nums       []int
	Channel    Channel
	rc         int
	devCommits int
}

var versionRE = regexp.MustCompile(`^v([0-9]+(?:\.[0-9]+)*)(?:-(p11|rc([0-9]+)|dev\.([0-9]+)\.g[0-9a-f]+))?$`)

// ParseVersion parses a release version. A local build ("dev") or any other
// format is an error.
func ParseVersion(s string) (Version, error) {
	m := versionRE.FindStringSubmatch(s)
	if m == nil {
		return Version{}, fmt.Errorf("%q is not a pqvolt release version (v<N>.<N>... with -p11, -rc<N> or -dev.<n>.g<sha>)", s)
	}
	v := Version{raw: s, Channel: Stable}
	for _, p := range strings.Split(m[1], ".") {
		n, err := strconv.Atoi(p)
		if err != nil {
			return Version{}, fmt.Errorf("version %q: %w", s, err)
		}
		v.nums = append(v.nums, n)
	}
	var err error
	switch {
	case m[3] != "":
		v.Channel = RC
		v.rc, err = strconv.Atoi(m[3])
	case m[4] != "":
		v.Channel = Dev
		v.devCommits, err = strconv.Atoi(m[4])
	}
	if err != nil {
		// Fail closed: an out-of-range number must not read as 0.
		return Version{}, fmt.Errorf("version %q: %w", s, err)
	}
	return v, nil
}

func (v Version) String() string { return v.raw }

// Family of the version's channel.
func (v Version) Family() Family { return v.Channel.Family() }

// Compare orders two versions: -1, 0 or 1. The numeric base compares first
// (missing parts count as 0, so v1.0.25 == v1.0.25.0 < v1.0.25.1). On the same
// base: an rc sorts before the stable (rc1 < rc2 < stable), dev builds by their
// commit count. Versions of different families are only ever compared by
// callers that filtered by family first; there the channel rank decides
// (dev < rc < stable), which is arbitrary but total.
func Compare(a, b Version) int {
	n := len(a.nums)
	if len(b.nums) > n {
		n = len(b.nums)
	}
	for i := 0; i < n; i++ {
		x, y := at(a.nums, i), at(b.nums, i)
		if x != y {
			return sign(x - y)
		}
	}
	if ra, rb := rank(a.Channel), rank(b.Channel); ra != rb {
		return sign(ra - rb)
	}
	switch a.Channel {
	case RC:
		return sign(a.rc - b.rc)
	case Dev:
		return sign(a.devCommits - b.devCommits)
	}
	return 0
}

func at(s []int, i int) int {
	if i < len(s) {
		return s[i]
	}
	return 0
}

func rank(c Channel) int {
	switch c {
	case Dev:
		return 0
	case RC:
		return 1
	}
	return 2
}

func sign(x int) int {
	switch {
	case x < 0:
		return -1
	case x > 0:
		return 1
	}
	return 0
}
