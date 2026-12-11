package selfupdate

import (
	"encoding/json"
	"fmt"
	"regexp"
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

// Manifest is a release's release.json.
type Manifest struct {
	Schema  int
	Version Version
	Channel Channel
	Family  Family
	Commit  string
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
	Version string  `json:"version"`
	Channel string  `json:"channel"`
	Family  string  `json:"family"`
	Commit  string  `json:"commit,omitempty"`
	Assets  []Asset `json:"assets"`
}

var (
	assetNameRE = regexp.MustCompile(`^[A-Za-z0-9._+-]+$`)
	sha256RE    = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// MaxManifestSize bounds the release.json download.
const MaxManifestSize = 1 << 20

// ParseManifest parses and checks a release.json: schema 1, a release
// version whose channel and family match the stated ones, plain file names
// and lowercase hex sha256 digests.
func ParseManifest(b []byte) (*Manifest, error) {
	var j manifestJSON
	if err := json.Unmarshal(b, &j); err != nil {
		return nil, fmt.Errorf("release.json: %w", err)
	}
	if j.Schema != 1 {
		return nil, fmt.Errorf("release.json: schema %d is not supported (this pqvolt reads schema 1; update by hand with install.sh)", j.Schema)
	}
	v, err := ParseVersion(j.Version)
	if err != nil {
		return nil, fmt.Errorf("release.json: %w", err)
	}
	if Channel(j.Channel) != v.Channel {
		return nil, fmt.Errorf("release.json: channel %q does not match version %s (%s)", j.Channel, v, v.Channel)
	}
	if Family(j.Family) != v.Family() {
		return nil, fmt.Errorf("release.json: family %q does not match version %s (%s)", j.Family, v, v.Family())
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
	return &Manifest{Schema: j.Schema, Version: v, Channel: v.Channel, Family: v.Family(), Commit: j.Commit, Assets: j.Assets}, nil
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
		return Asset{}, fmt.Errorf("release %s has no %s build for %s", m.Version, variant, platform)
	case 1:
		return found[0], nil
	}
	return Asset{}, fmt.Errorf("release %s lists more than one %s build for %s", m.Version, variant, platform)
}
