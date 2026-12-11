package selfupdate

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// CLI variants, as release.json names them (.github/scripts/release-json.sh).
const (
	VariantPlain          = "plain"            // pqvolt-<os>-<arch>[.exe]: -tags pkcs11 (+ tpm_embed)
	VariantNoPKCS11Static = "no-pkcs11-static" // pqvolt-linux-<arch>-no-pkcs11-static: no tags
	VariantTPMStatic      = "tpm-static"       // pqvolt-linux-<arch>-tpm-static: -tags tpm_static
)

// Asset kinds in release.json.
const (
	KindCLI       = "cli"
	KindCLIAlias  = "cli-alias"
	KindModule    = "module"
	KindApp       = "app"
	KindInstaller = "installer"
	KindFile      = "file"
)

// ManifestSchema is the release.json schema this pqvolt reads.
const ManifestSchema = 2

// Manifest is a release's release.json (schema 2): which release it is, the
// build its binaries are (base, N, commit: for rc/stable the same as the dev
// build they were promoted from) and every file with its sha256.
type Manifest struct {
	Release string  // the tag: v<base>-rc<M>, v<base>[-p11], or dev
	Channel Channel // from the tag
	Build   Build
	Assets  []Asset
}

// Asset is one published file of a release.
type Asset struct {
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Platform string `json:"platform,omitempty"`
	Variant  string `json:"variant,omitempty"`
	SHA256   string `json:"sha256"`
}

type manifestJSON struct {
	Schema  int     `json:"schema"`
	Release string  `json:"release"`
	Channel string  `json:"channel"`
	Base    string  `json:"base"`
	Build   int     `json:"build"`
	Commit  string  `json:"commit"`
	Assets  []Asset `json:"assets"`
}

var (
	assetNameRE = regexp.MustCompile(`^[A-Za-z0-9._+-]+$`)
	sha256RE    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	fullSHARE   = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// MaxManifestSize bounds the release.json download.
const MaxManifestSize = 1 << 20

// ParseManifest parses and checks a release.json: schema 2, a release tag
// whose channel is the stated one and whose base is the build's base (the dev
// release: any base), a full 40-hex commit, plain file names and lowercase
// hex sha256 digests.
func ParseManifest(b []byte) (*Manifest, error) {
	var j manifestJSON
	if err := json.Unmarshal(b, &j); err != nil {
		return nil, fmt.Errorf("release.json: %w", err)
	}
	if j.Schema != ManifestSchema {
		return nil, fmt.Errorf("release.json: schema %d is not supported (this pqvolt reads schema %d; update by hand with install.sh)", j.Schema, ManifestSchema)
	}
	ch, tagBase, ok := ParseTag(j.Release)
	if !ok {
		return nil, fmt.Errorf("release.json: release %q is not a pqvolt release tag", j.Release)
	}
	if Channel(j.Channel) != ch {
		return nil, fmt.Errorf("release.json: channel %q does not match release %s (%s)", j.Channel, j.Release, ch)
	}
	if !fullSHARE.MatchString(j.Commit) {
		return nil, fmt.Errorf("release.json: commit %q is not a full hex commit", j.Commit)
	}
	build, err := ParseBuild(j.Base, strconv.Itoa(j.Build), j.Commit)
	if err != nil {
		return nil, fmt.Errorf("release.json: %w", err)
	}
	if ch != Dev && tagBase != build.Base {
		return nil, fmt.Errorf("release.json: release %s is not of base v%s", j.Release, build.Base)
	}
	if len(j.Assets) == 0 {
		return nil, fmt.Errorf("release.json: no assets")
	}
	for _, a := range j.Assets {
		if !assetNameRE.MatchString(a.Name) || strings.HasPrefix(a.Name, ".") {
			return nil, fmt.Errorf("release.json: asset name %q is not a plain file name", a.Name)
		}
		if !sha256RE.MatchString(a.SHA256) {
			return nil, fmt.Errorf("release.json: asset %s: sha256 %q is not 64 lowercase hex digits", a.Name, a.SHA256)
		}
	}
	return &Manifest{Release: j.Release, Channel: ch, Build: build, Assets: j.Assets}, nil
}

// CLIAsset is the CLI binary for platform (<goos>-<goarch>) and variant.
// Aliases (nvolt-windows-*.exe) are never picked; two matches are an error.
func (m *Manifest) CLIAsset(platform, variant string) (Asset, error) {
	var found []Asset
	for _, a := range m.Assets {
		if a.Kind == KindCLI && a.Platform == platform && a.Variant == variant {
			found = append(found, a)
		}
	}
	switch len(found) {
	case 0:
		return Asset{}, fmt.Errorf("release %s has no %s build for %s", m.Release, variant, platform)
	case 1:
		return found[0], nil
	}
	return Asset{}, fmt.Errorf("release %s lists more than one %s build for %s", m.Release, variant, platform)
}
