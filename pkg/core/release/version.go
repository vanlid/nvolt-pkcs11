// Package release is the release model shared by `pqvolt self-update`
// (internal/selfupdate) and the apps (pkg/mobile): the build identity, the
// release.json each release publishes (.github/scripts/release-json.sh; the
// signer adds the signed APK), its hybrid signature release.json.sig with
// the public keys compiled in (keys.go), and the update rule (Decide). Pure
// Go, no network: the clients fetch the files and call Verify and Decide.
//
// Build once, promote (user ruling 2026-12-11, "Both in rc1"): a binary is
// built once, on develop, and an rc or stable release re-publishes the same
// bytes. So a binary carries no channel. It carries its build identity
//
//	v<base> (build <N>, g<commit>)
//
// with N the commit count of the built commit (same commit = same N). What a
// binary follows comes from outside the bytes:
//   - family: the CLI's install name (pqvolt and the nvolt alias = release,
//     pqvolt-dev = dev), the app's own identity; families never mix and each
//     trusts only its own signing keys;
//   - channel, release family only: a per-machine setting, stable (default)
//     or rc (= release candidates and stables). The dev family follows dev.
//
// A binary updates only to a strictly higher (base, N) in a release of a
// channel it follows: never a downgrade, and the same build is up to date.
package release

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

// Channel is the kind of a release: stable, rc or the rolling dev release.
type Channel string

const (
	Stable Channel = "stable"
	RC     Channel = "rc"
	Dev    Channel = "dev"
)

// Family groups the binaries that update into each other. It comes from the
// install name, never from the binary.
type Family string

const (
	FamilyRelease Family = "release"
	FamilyDev     Family = "dev"
)

// Build is a binary's (or a release's) build identity.
type Build struct {
	base   []int
	Base   string // "1.0.25.3"
	N      int    // commit count of the built commit
	Commit string // full or short hex commit
}

var (
	baseRE   = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*$`)
	commitRE = regexp.MustCompile(`^[0-9a-f]{7,40}$`)
)

// ParseBuild checks a build identity: base "1.0.25.3" (a leading "v" is
// accepted), N as decimal text, commit as hex (a leading "g" is accepted).
// An unstamped local build (base "dev") is an error.
func ParseBuild(base, n, commit string) (Build, error) {
	base = strings.TrimPrefix(base, "v")
	if !baseRE.MatchString(base) {
		return Build{}, fmt.Errorf("version %q is not a release base (v<N>.<N>...)", base)
	}
	b := Build{Base: base, Commit: strings.TrimPrefix(commit, "g")}
	var err error
	if b.base, err = parseBase(base); err != nil {
		return Build{}, err
	}
	if b.N, err = strconv.Atoi(n); err != nil || b.N <= 0 || strconv.Itoa(b.N) != n {
		return Build{}, fmt.Errorf("build number %q is not a positive decimal", n)
	}
	if !commitRE.MatchString(b.Commit) {
		return Build{}, fmt.Errorf("commit %q is not a hex commit", commit)
	}
	return b, nil
}

// String is the version as `pqvolt --version` shows it.
func (b Build) String() string {
	c := b.Commit
	if len(c) > 7 {
		c = c[:7]
	}
	return fmt.Sprintf("v%s (build %d, g%s)", b.Base, b.N, c)
}

func parseBase(base string) ([]int, error) {
	if !baseRE.MatchString(base) {
		return nil, fmt.Errorf("version %q is not a release base (v<N>.<N>...)", base)
	}
	var out []int
	for _, p := range strings.Split(base, ".") {
		x, err := strconv.Atoi(p)
		if err != nil {
			return nil, fmt.Errorf("version %q: %w", base, err)
		}
		out = append(out, x)
	}
	return out, nil
}

// compareBase orders bases (missing parts count as 0).
func compareBase(a, b []int) int {
	n := len(a)
	if len(b) > n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if x, y := at(a, i), at(b, i); x != y {
			return signum(x - y)
		}
	}
	return 0
}

// CompareBase orders two bases ("1.0.25.3"; a leading v is accepted). A
// base that does not parse sorts below every valid one.
func CompareBase(a, b string) int {
	x, errA := parseBase(strings.TrimPrefix(a, "v"))
	y, errB := parseBase(strings.TrimPrefix(b, "v"))
	switch {
	case errA != nil && errB != nil:
		return 0
	case errA != nil:
		return -1
	case errB != nil:
		return 1
	}
	return compareBase(x, y)
}

// Compare orders builds by base, then by N.
func Compare(a, b Build) int {
	if c := compareBase(a.base, b.base); c != 0 {
		return c
	}
	return signum(a.N - b.N)
}

// SameCommit reports whether a and b name the same commit (one may be the
// short form of the other, at least 7 digits).
func SameCommit(a, b string) bool {
	if len(a) > len(b) {
		a, b = b, a
	}
	return len(a) >= 7 && strings.HasPrefix(b, a)
}

func at(s []int, i int) int {
	if i < len(s) {
		return s[i]
	}
	return 0
}

func signum(x int) int {
	switch {
	case x < 0:
		return -1
	case x > 0:
		return 1
	}
	return 0
}

// DevTag is the tag of the rolling dev release.
const DevTag = "dev"

var (
	rcTagRE     = regexp.MustCompile(`^v([0-9]+(?:\.[0-9]+)*)-rc([1-9][0-9]*)$`)
	stableTagRE = regexp.MustCompile(`^v([0-9]+(?:\.[0-9]+)*)(?:-p11)?$`)
)

// ParseTag returns a release tag's channel and base ("" for dev):
// v<base>-rc<M> = rc, v<base> or v<base>-p11 = stable, dev = the dev release.
func ParseTag(tag string) (Channel, string, bool) {
	if tag == DevTag {
		return Dev, "", true
	}
	if m := rcTagRE.FindStringSubmatch(tag); m != nil {
		return RC, m[1], true
	}
	if m := stableTagRE.FindStringSubmatch(tag); m != nil {
		return Stable, m[1], true
	}
	return "", "", false
}

// CompareTags orders two release tags by how new they are: by base, then a
// stable (v<base>, v<base>-p11: promoted from an rc) above every rc of its
// base, then the higher rc number. dev equals dev; tags that do not parse
// sort below every valid one.
func CompareTags(a, b string) int {
	ra, okA := tagRank(a)
	rb, okB := tagRank(b)
	switch {
	case !okA && !okB:
		return 0
	case !okA:
		return -1
	case !okB:
		return 1
	}
	if c := compareBase(ra.base, rb.base); c != 0 {
		return c
	}
	return signum(ra.n - rb.n)
}

type tagRankT struct {
	base []int
	n    int // rc number; stable and dev: above every rc
}

func tagRank(tag string) (tagRankT, bool) {
	if tag == DevTag {
		return tagRankT{n: math.MaxInt}, true
	}
	if m := rcTagRE.FindStringSubmatch(tag); m != nil {
		b, err := parseBase(m[1])
		n, err2 := strconv.Atoi(m[2])
		return tagRankT{base: b, n: n}, err == nil && err2 == nil
	}
	if m := stableTagRE.FindStringSubmatch(tag); m != nil {
		b, err := parseBase(m[1])
		return tagRankT{base: b, n: math.MaxInt}, err == nil
	}
	return tagRankT{}, false
}
