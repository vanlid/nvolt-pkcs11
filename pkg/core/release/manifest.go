package release

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Release file names.
const (
	ManifestName = "release.json"     // signed (release.json.sig) and read by the clients
	SigName      = "release.json.sig" // its signature (releasesig.go)
	// UnsignedManifestName: what release.yml publishes on a tag (attested);
	// the signer turns it into release.json (+ the signed APK) and signs it.
	UnsignedManifestName = "release-unsigned.json"
)

// CLI variants, as release.json names them (.github/scripts/release-json.sh).
const (
	VariantPlain          = "plain"            // pqvolt-<os>-<arch>[.exe]: -tags pkcs11 (+ tpm_embed)
	VariantNoPKCS11Static = "no-pkcs11-static" // pqvolt-linux-<arch>-no-pkcs11-static: no tags
	VariantTPMStatic      = "tpm-static"       // pqvolt-linux-<arch>-tpm-static: -tags tpm_static
	VariantSE             = "se"               // pqvolt-se-darwin-<arch> (KindHelper)
)

// Asset kinds in release.json.
const (
	KindCLI      = "cli"
	KindCLIAlias = "cli-alias"
	KindModule   = "module"
	// KindHelper: the macOS Secure Enclave helper pqvolt-se-darwin-<arch>
	// (tools/pqvolt-se), installed as pqvolt-se next to pqvolt. Variant
	// VariantSE.
	KindHelper    = "helper"
	KindApp       = "app"
	KindInstaller = "installer"
	KindFile      = "file"
)

// ManifestSchema is the release.json schema this pqvolt reads.
const ManifestSchema = 2

// Manifest is a release's release.json (schema 2): which release it is, the
// build its binaries are (base, N, commit: for rc/stable the same as the dev
// build they were promoted from) and every file with its sha256 and size.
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
	Size     int64  `json:"size"`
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
// hex sha256 digests, a positive size, no name twice, names in C order (as
// release-json.sh and Marshal write them), and each asset's kind, platform
// and variant exactly ClassifyAsset(name).
//
// Strict JSON: only the known keys, spelled exactly (Go matches keys
// case-insensitively and lets the last of two win, jq does neither, so a
// "RELEASE" or a second "release" could make the signer's jq and this parser
// read different values), no key twice, no unknown field, nothing after the
// object.
func ParseManifest(b []byte) (*Manifest, error) {
	if err := checkManifestKeys(b); err != nil {
		return nil, fmt.Errorf("release.json: %w", err)
	}
	var j manifestJSON
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&j); err != nil {
		return nil, fmt.Errorf("release.json: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("release.json: data after the JSON object")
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
	for i, a := range j.Assets {
		if !assetNameRE.MatchString(a.Name) || strings.HasPrefix(a.Name, ".") {
			return nil, fmt.Errorf("release.json: asset name %q is not a plain file name", a.Name)
		}
		if !sha256RE.MatchString(a.SHA256) {
			return nil, fmt.Errorf("release.json: asset %s: sha256 %q is not 64 lowercase hex digits", a.Name, a.SHA256)
		}
		if a.Size <= 0 {
			return nil, fmt.Errorf("release.json: asset %s: size %d is not positive", a.Name, a.Size)
		}
		if i > 0 && j.Assets[i-1].Name >= a.Name {
			return nil, fmt.Errorf("release.json: asset %s is listed twice or out of order", a.Name)
		}
		if k, p, v := ClassifyAsset(a.Name); a.Kind != k || a.Platform != p || a.Variant != v {
			return nil, fmt.Errorf("release.json: asset %s is listed as kind %q platform %q variant %q, but its name makes it %q %q %q", a.Name, a.Kind, a.Platform, a.Variant, k, p, v)
		}
	}
	return &Manifest{Release: j.Release, Channel: ch, Build: build, Assets: j.Assets}, nil
}

// The exact keys of release.json (manifestJSON) and of an asset (Asset).
var (
	manifestKeys = map[string]bool{"schema": true, "release": true, "channel": true, "base": true, "build": true, "commit": true, "assets": true}
	assetKeys    = map[string]bool{"name": true, "kind": true, "platform": true, "variant": true, "sha256": true, "size": true}
)

// checkManifestKeys walks release.json's tokens: one object with only
// manifestKeys, "assets" an array of objects with only assetKeys, every other
// value a scalar, and no key twice in an object.
func checkManifestKeys(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := checkObject(dec, manifestKeys, true); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("data after the JSON object")
	}
	return nil
}

// checkObject reads one object; top: its "assets" value is the asset array.
func checkObject(dec *json.Decoder, allowed map[string]bool, top bool) error {
	if t, err := dec.Token(); err != nil {
		return err
	} else if t != json.Delim('{') {
		return fmt.Errorf("expected an object, found %v", t)
	}
	seen := map[string]bool{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		key, _ := t.(string)
		if !allowed[key] {
			return fmt.Errorf("unknown key %q", key)
		}
		if seen[key] {
			return fmt.Errorf("key %q twice", key)
		}
		seen[key] = true
		if top && key == "assets" {
			if err := checkAssets(dec); err != nil {
				return err
			}
			continue
		}
		v, err := dec.Token()
		if err != nil {
			return err
		}
		if _, nested := v.(json.Delim); nested {
			return fmt.Errorf("key %q: expected a plain value", key)
		}
	}
	_, err := dec.Token() // '}'
	return err
}

func checkAssets(dec *json.Decoder) error {
	if t, err := dec.Token(); err != nil {
		return err
	} else if t != json.Delim('[') {
		return errors.New(`"assets" is not an array`)
	}
	for dec.More() {
		if err := checkObject(dec, assetKeys, false); err != nil {
			return fmt.Errorf("assets: %w", err)
		}
	}
	_, err := dec.Token() // ']'
	return err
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

// HelperAsset is the Secure Enclave helper for platform (darwin-<arch>):
// found = false when the release lists none; two matches are an error.
func (m *Manifest) HelperAsset(platform string) (a Asset, found bool, err error) {
	var all []Asset
	for _, x := range m.Assets {
		if x.Kind == KindHelper && x.Platform == platform && x.Variant == VariantSE {
			all = append(all, x)
		}
	}
	switch len(all) {
	case 0:
		return Asset{}, false, nil
	case 1:
		return all[0], true, nil
	}
	return Asset{}, false, fmt.Errorf("release %s lists more than one Secure Enclave helper for %s", m.Release, platform)
}

// AppAsset is the app file for platform (android, ios) and variant
// (signed, unsigned); two matches are an error.
func (m *Manifest) AppAsset(platform, variant string) (Asset, error) {
	var found []Asset
	for _, a := range m.Assets {
		if a.Kind == KindApp && a.Platform == platform && a.Variant == variant {
			found = append(found, a)
		}
	}
	switch len(found) {
	case 0:
		return Asset{}, fmt.Errorf("release %s has no %s %s app", m.Release, variant, platform)
	case 1:
		return found[0], nil
	}
	return Asset{}, fmt.Errorf("release %s lists more than one %s %s app", m.Release, variant, platform)
}

var (
	cliRE       = regexp.MustCompile(`^pqvolt-(linux|darwin|windows)-(amd64|arm64)(\.exe)?$`)
	cliStaticRE = regexp.MustCompile(`^pqvolt-(linux)-(amd64|arm64)-(no-pkcs11-static|tpm-static)$`)
	cliAliasRE  = regexp.MustCompile(`^nvolt-windows-(amd64|arm64)\.exe$`)
	moduleRE    = regexp.MustCompile(`^wolfpkcs11-tpm-(linux|windows)-(amd64|arm64)(-debug)?\.(so|dll)$`)
	helperRE    = regexp.MustCompile(`^pqvolt-se-(darwin)-(amd64|arm64)$`)
)

// ClassifyAsset is the kind, platform and variant of a release file by its
// name: the same table as .github/scripts/release-json.sh.
func ClassifyAsset(name string) (kind, platform, variant string) {
	if m := cliRE.FindStringSubmatch(name); m != nil {
		return KindCLI, m[1] + "-" + m[2], VariantPlain
	}
	if m := cliStaticRE.FindStringSubmatch(name); m != nil {
		return KindCLI, m[1] + "-" + m[2], m[3]
	}
	if m := cliAliasRE.FindStringSubmatch(name); m != nil {
		return KindCLIAlias, "windows-" + m[1], VariantPlain
	}
	if m := moduleRE.FindStringSubmatch(name); m != nil {
		return KindModule, m[1] + "-" + m[2], "tpm" + m[3]
	}
	if m := helperRE.FindStringSubmatch(name); m != nil {
		return KindHelper, m[1] + "-" + m[2], VariantSE
	}
	switch name {
	case "pqvolt-android-unsigned.apk":
		return KindApp, "android", "unsigned"
	case "pqvolt-android.apk":
		return KindApp, "android", "signed"
	case "pqvolt-ios.ipa":
		return KindApp, "ios", "unsigned"
	case "install.sh":
		return KindInstaller, "", ""
	}
	return KindFile, "", ""
}

// AddAsset adds a file (classified by its name) to m, keeping the names in
// C order. A name already listed is refused.
func (m *Manifest) AddAsset(name, sha256Hex string, size int64) error {
	if !assetNameRE.MatchString(name) || strings.HasPrefix(name, ".") {
		return fmt.Errorf("asset name %q is not a plain file name", name)
	}
	if !sha256RE.MatchString(sha256Hex) || size <= 0 {
		return fmt.Errorf("asset %s: bad sha256 or size", name)
	}
	for _, a := range m.Assets {
		if a.Name == name {
			return fmt.Errorf("release %s already lists %s", m.Release, name)
		}
	}
	kind, platform, variant := ClassifyAsset(name)
	m.Assets = append(m.Assets, Asset{Name: name, Kind: kind, Platform: platform, Variant: variant, SHA256: sha256Hex, Size: size})
	sort.SliceStable(m.Assets, func(i, j int) bool { return m.Assets[i].Name < m.Assets[j].Name })
	return nil
}

// Marshal writes m in exactly the layout of .github/scripts/release-json.sh
// (one asset per line), so a release.json the signer rebuilds looks like
// the one release.yml made.
func (m *Manifest) Marshal() []byte {
	var b bytes.Buffer
	q := func(s string) string { j, _ := json.Marshal(s); return string(j) }
	fmt.Fprintf(&b, "{\n  \"schema\": %d,\n  \"release\": %s,\n  \"channel\": %s,\n  \"base\": %s,\n  \"build\": %d,\n  \"commit\": %s,\n  \"assets\": [\n",
		ManifestSchema, q(m.Release), q(string(m.Channel)), q(m.Build.Base), m.Build.N, q(m.Build.Commit))
	for i, a := range m.Assets {
		fmt.Fprintf(&b, "    {\"name\": %s, \"kind\": %s", q(a.Name), q(a.Kind))
		if a.Platform != "" {
			fmt.Fprintf(&b, ", \"platform\": %s, \"variant\": %s", q(a.Platform), q(a.Variant))
		}
		fmt.Fprintf(&b, ", \"sha256\": %s, \"size\": %d}", q(a.SHA256), a.Size)
		if i < len(m.Assets)-1 {
			b.WriteString(",")
		}
		b.WriteString("\n")
	}
	b.WriteString("  ]\n}\n")
	return b.Bytes()
}
