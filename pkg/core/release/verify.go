package release

import (
	"fmt"
	"sort"

	"github.com/iluxav/nvolt/pkg/core/sign"
)

// Verify is the one check a client runs on a release's release.json and
// release.json.sig, downloaded from the release tagged tag: the signature
// with the keys compiled in for family fam (KeysFor) BEFORE anything in
// release.json is read, then that release.json is for that very release
// (tag, so its channel and base) and of a channel family fam can follow. Any
// failure is an error: the caller must not use this release, nor fall back
// to an older one.
func Verify(releaseJSON, sig []byte, fam Family, tag string) (*Manifest, error) {
	keys, err := KeysFor(fam)
	if err != nil {
		return nil, err
	}
	return VerifyWithKeys(keys, releaseJSON, sig, fam, tag)
}

// VerifyWithKeys is Verify with an explicit trust list (tests, `pqvolt
// release-key verify --key`).
func VerifyWithKeys(keys []sign.PublicKey, releaseJSON, sig []byte, fam Family, tag string) (*Manifest, error) {
	if len(releaseJSON) > MaxManifestSize {
		return nil, fmt.Errorf("%s is larger than %d bytes", ManifestName, MaxManifestSize)
	}
	if _, err := VerifyReleaseJSON(keys, releaseJSON, sig); err != nil {
		return nil, err
	}
	m, err := ParseManifest(releaseJSON)
	if err != nil {
		return nil, err
	}
	if m.Release != tag {
		return nil, fmt.Errorf("its signed release.json is for %s", m.Release)
	}
	if !Follows(fam, Stable, m.Channel) && !Follows(fam, RC, m.Channel) {
		return nil, fmt.Errorf("its release.json is of channel %s, which the %s family never follows", m.Channel, fam)
	}
	return m, nil
}

// Candidates are the verified manifests ms that current (of family fam, with
// channel setting) may update to, best first: a channel it follows, a build
// strictly above current (never a downgrade, the same build is up to date),
// higher (base, N) first, and of two releases of the same build (an rc and
// its promoted stable) the stable first.
func Candidates(current Build, fam Family, setting Channel, ms []*Manifest) []*Manifest {
	var out []*Manifest
	for _, m := range ms {
		if m != nil && Follows(fam, setting, m.Channel) && Compare(m.Build, current) > 0 {
			out = append(out, m)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if c := Compare(out[i].Build, out[j].Build); c != 0 {
			return c > 0
		}
		return out[i].Channel == Stable && out[j].Channel != Stable
	})
	return out
}

// Decide is the release current should update to, or nil: the first of
// Candidates.
func Decide(current Build, fam Family, setting Channel, ms []*Manifest) *Manifest {
	if c := Candidates(current, fam, setting, ms); len(c) > 0 {
		return c[0]
	}
	return nil
}
