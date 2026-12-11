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
	if m.Release != "v1.0.25.3-rc1" || m.Channel != RC || m.Build.Base != "1.0.25.3" || m.Build.N != 1234 ||
		m.Build.Commit != "5b1e9b1c0ffee0000000000000000000000000aa" {
		t.Fatalf("manifest = %+v", m)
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
	sub := func(old, new string) string {
		if !strings.Contains(good, old) {
			t.Fatalf("golden has no %q", old)
		}
		return strings.Replace(good, old, new, 1)
	}
	tests := []struct {
		name string
		body string
	}{
		{"not JSON", "{"},
		{"schema 1", sub(`"schema": 2`, `"schema": 1`)},
		{"schema 3", sub(`"schema": 2`, `"schema": 3`)},
		{"channel mismatch", sub(`"channel": "rc"`, `"channel": "stable"`)},
		{"tag of another base", sub(`"release": "v1.0.25.3-rc1"`, `"release": "v1.0.25.4-rc1"`)},
		{"not a tag", sub(`"release": "v1.0.25.3-rc1"`, `"release": "v1.0.25.3-dev.1.gabc"`)},
		{"short commit", sub(`"commit": "5b1e9b1c0ffee0000000000000000000000000aa"`, `"commit": "5b1e9b1"`)},
		{"build 0", sub(`"build": 1234`, `"build": 0`)},
		{"build as text", sub(`"build": 1234`, `"build": "1234"`)},
		{"bad base", sub(`"base": "1.0.25.3"`, `"base": "v1.0.25.3-rc1"`)},
		{"no assets", `{"schema": 2, "release": "dev", "channel": "dev", "base": "1.0.25.3", "build": 3, "commit": "5b1e9b1c0ffee0000000000000000000000000aa", "assets": []}`},
		{"path in a name", sub(`"name": "install.sh"`, `"name": "../install.sh"`)},
		{"hidden name", sub(`"name": "install.sh"`, `"name": ".install.sh"`)},
		{"uppercase digest", strings.Replace(good, `"sha256": "1be88d`, `"sha256": "1BE88D`, 1)},
	}
	for _, tt := range tests {
		if _, err := ParseManifest([]byte(tt.body)); err == nil {
			t.Errorf("%s: accepted", tt.name)
		}
	}
	// The dev release carries any base.
	dev := sub(`"release": "v1.0.25.3-rc1"`, `"release": "dev"`)
	dev = strings.Replace(dev, `"channel": "rc"`, `"channel": "dev"`, 1)
	if m, err := ParseManifest([]byte(dev)); err != nil || m.Channel != Dev {
		t.Fatalf("dev: %v", err)
	}
}

func TestParseManifestDuplicateCLIAsset(t *testing.T) {
	sha := strings.Repeat("a", 64)
	m, err := ParseManifest([]byte(`{"schema": 2, "release": "v1.0.25.3", "channel": "stable", "base": "1.0.25.3", "build": 3, "commit": "` + strings.Repeat("b", 40) + `", "assets": [
	  {"name": "pqvolt-linux-amd64", "kind": "cli", "platform": "linux-amd64", "variant": "plain", "sha256": "` + sha + `"},
	  {"name": "pqvolt-linux-amd64-copy", "kind": "cli", "platform": "linux-amd64", "variant": "plain", "sha256": "` + sha + `"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.CLIAsset("linux-amd64", VariantPlain); err == nil {
		t.Fatal("two plain linux-amd64 binaries accepted")
	}
}

func TestVariantFromTags(t *testing.T) {
	for _, tt := range []struct {
		pkcs11, tpmStatic bool
		want              string
	}{
		{true, false, VariantPlain},
		{false, false, VariantNoPKCS11Static},
		{false, true, VariantTPMStatic},
		{true, true, VariantTPMStatic},
	} {
		if got := variantFromTags(tt.pkcs11, tt.tpmStatic); got != tt.want {
			t.Errorf("variantFromTags(%v, %v) = %s, want %s", tt.pkcs11, tt.tpmStatic, got, tt.want)
		}
	}
}
