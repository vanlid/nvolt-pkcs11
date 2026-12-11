package selfupdate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The golden release.json of .github/scripts/test-release-json.sh: what the
// release job publishes is what this package reads.
func goldenManifest(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", ".github", "scripts", "testdata", "release-json", "release.json"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseManifestGolden(t *testing.T) {
	m, err := ParseManifest(goldenManifest(t))
	if err != nil {
		t.Fatal(err)
	}
	if m.Version.String() != "v1.0.25.3-rc1" || m.Channel != RC || m.Family != FamilyRelease {
		t.Fatalf("manifest = %s %s %s", m.Version, m.Channel, m.Family)
	}
	tests := []struct {
		platform, variant, want string
	}{
		{"linux-amd64", VariantPlain, "pqvolt-linux-amd64"},
		{"linux-arm64", VariantTPMStatic, "pqvolt-linux-arm64-tpm-static"},
		{"linux-amd64", VariantNoPKCS11Static, "pqvolt-linux-amd64-no-pkcs11-static"},
		{"windows-arm64", VariantPlain, "pqvolt-windows-arm64.exe"}, // not the nvolt-*.exe alias
		{"darwin-arm64", VariantPlain, "pqvolt-darwin-arm64"},
	}
	for _, tt := range tests {
		a, err := m.CLIAsset(tt.platform, tt.variant)
		if err != nil {
			t.Errorf("CLIAsset(%s, %s): %v", tt.platform, tt.variant, err)
			continue
		}
		if a.Name != tt.want || len(a.SHA256) != 64 {
			t.Errorf("CLIAsset(%s, %s) = %+v, want %s", tt.platform, tt.variant, a, tt.want)
		}
	}
	if _, err := m.CLIAsset("darwin-arm64", VariantNoPKCS11Static); err == nil {
		t.Error("CLIAsset(darwin-arm64, no-pkcs11-static) found an asset; the release has none")
	}
	if _, err := m.CLIAsset("android", "unsigned"); err == nil {
		t.Error("CLIAsset found an app as a CLI asset")
	}
}

func TestParseManifestRefuses(t *testing.T) {
	good := string(goldenManifest(t))
	tests := []struct {
		name string
		body string
		want string
	}{
		{"not json", "{", "release.json"},
		{"schema 2", strings.Replace(good, `"schema": 1`, `"schema": 2`, 1), "schema"},
		{"bad version", strings.Replace(good, `"version": "v1.0.25.3-rc1"`, `"version": "dev"`, 1), "release version"},
		{"channel disagrees with version", strings.Replace(good, `"channel": "rc"`, `"channel": "stable"`, 1), "channel"},
		{"family disagrees with channel", strings.Replace(good, `"family": "release"`, `"family": "dev"`, 1), "family"},
		{"bad sha256", strings.Replace(good, `"sha256": "9f2884265da9f4a6d17e6bc3a90a6b75b34b0d345aa3852c13cb459973279813"`, `"sha256": "9F28"`, 1), "sha256"},
		{"path in a name", strings.Replace(good, `"name": "pqvolt-linux-amd64"`, `"name": "../pqvolt-linux-amd64"`, 1), "name"},
		{"no assets", `{"schema": 1, "version": "v1.0.25.3-rc1", "channel": "rc", "family": "release", "assets": []}`, "no assets"},
	}
	for _, tt := range tests {
		_, err := ParseManifest([]byte(tt.body))
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: err = %v, want one containing %q", tt.name, err, tt.want)
		}
	}
}

func TestParseManifestDuplicateCLIAsset(t *testing.T) {
	good := string(goldenManifest(t))
	dup := strings.Replace(good, `"name": "pqvolt-linux-amd64-tpm-static", "kind": "cli", "platform": "linux-amd64", "variant": "tpm-static"`,
		`"name": "pqvolt-linux-amd64-tpm-static", "kind": "cli", "platform": "linux-amd64", "variant": "plain"`, 1)
	m, err := ParseManifest([]byte(dup))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.CLIAsset("linux-amd64", VariantPlain); err == nil || !strings.Contains(err.Error(), "more than one") {
		t.Fatalf("two plain linux-amd64 assets: err = %v", err)
	}
}

func TestVariantFromTags(t *testing.T) {
	tests := []struct {
		pkcs11, tpmStatic bool
		want              string
	}{
		{true, false, VariantPlain},
		{false, true, VariantTPMStatic},
		{true, true, VariantTPMStatic}, // no release builds this; tpm-static is the closer match
		{false, false, VariantNoPKCS11Static},
	}
	for _, tt := range tests {
		if got := variantFromTags(tt.pkcs11, tt.tpmStatic); got != tt.want {
			t.Errorf("variantFromTags(pkcs11=%v, tpm_static=%v) = %s, want %s", tt.pkcs11, tt.tpmStatic, got, tt.want)
		}
	}
	// This test binary's own variant follows its build tags.
	if got, want := BuildVariant(), variantFromTags(tagPKCS11, tagTPMStatic); got != want {
		t.Errorf("BuildVariant() = %s, want %s", got, want)
	}
}
