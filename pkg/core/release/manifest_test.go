package release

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
	b, err := os.ReadFile(filepath.Join("..", "..", "..", ".github", "scripts", "testdata", "release-json", "release.json"))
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
		{"size 0", sub(`"size": 10}`, `"size": 0}`)},
		{"no size", sub(`, "size": 10}`, `}`)},
		{"size as text", sub(`"size": 10}`, `"size": "10"}`)},
		{"names out of order", sub(`"name": "install.sh"`, `"name": "zz.sh"`)},
		// L1 (rc1 review): strict JSON, so jq (the signer) and Go read the same values.
		{"case-variant keys (review example)", sub(`"assets": [`, `"RELEASE": "v1.0.25.3", "CHANNEL": "stable", "assets": [`)},
		{"case-variant key alone", sub(`"release": "v1.0.25.3-rc1"`, `"Release": "v1.0.25.3-rc1"`)},
		{"key twice", sub(`"channel": "rc",`, `"channel": "rc", "channel": "rc",`)},
		{"unknown top-level key", sub(`"schema": 2`, `"schema": 2, "note": "x"`)},
		{"unknown asset key", sub(`"name": "install.sh"`, `"name": "install.sh", "url": "https://x"`)},
		{"asset key twice", sub(`"name": "install.sh"`, `"name": "install.sh", "name": "install.sh"`)},
		{"case-variant asset key", sub(`"name": "install.sh"`, `"Name": "install.sh"`)},
		{"nested value", sub(`"base": "1.0.25.3"`, `"base": ["1.0.25.3"]`)},
		{"data after the object", good + `{}`},
		{"two objects", good + good},
		{"kind not the name's", sub(`{"name": "install.sh", "kind": "installer"`, `{"name": "install.sh", "kind": "cli"`)},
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

// A file can only be what its name says (ClassifyAsset): a second "plain
// linux-amd64 CLI" under another name, or an app listed as the CLI, is
// refused when parsing (L1, rc1 review), so CLIAsset never sees one.
func TestParseManifestKindMustMatchName(t *testing.T) {
	sha := strings.Repeat("a", 64)
	head := `{"schema": 2, "release": "v1.0.25.3", "channel": "stable", "base": "1.0.25.3", "build": 3, "commit": "` + strings.Repeat("b", 40) + `", "assets": [`
	cli := func(name string) string {
		return `{"name": "` + name + `", "kind": "cli", "platform": "linux-amd64", "variant": "plain", "sha256": "` + sha + `", "size": 1}`
	}
	for _, body := range []string{
		head + cli("pqvolt-linux-amd64") + `,` + cli("pqvolt-linux-amd64-copy") + `]}`,
		head + cli("a") + `]}`,
		head + cli("pqvolt-android-unsigned.apk") + `]}`,
		head + `{"name": "pqvolt-linux-amd64", "kind": "cli", "platform": "linux-arm64", "variant": "plain", "sha256": "` + sha + `", "size": 1}]}`,
		head + `{"name": "pqvolt-linux-amd64", "kind": "cli", "platform": "linux-amd64", "variant": "tpm-static", "sha256": "` + sha + `", "size": 1}]}`,
		head + `{"name": "pqvolt-linux-amd64", "kind": "file", "sha256": "` + sha + `", "size": 1}]}`,
	} {
		if _, err := ParseManifest([]byte(body)); err == nil {
			t.Errorf("accepted %s", body)
		}
	}
	m, err := ParseManifest([]byte(head + cli("pqvolt-linux-amd64") + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	if a, err := m.CLIAsset("linux-amd64", VariantPlain); err != nil || a.Name != "pqvolt-linux-amd64" {
		t.Fatalf("%+v %v", a, err)
	}
}

// Marshal writes exactly what release-json.sh writes: the signer's rebuilt
// release.json has the same layout as release.yml's.
func TestMarshalIsTheScriptLayout(t *testing.T) {
	g := goldenManifest(t)
	m, err := ParseManifest(g)
	if err != nil {
		t.Fatal(err)
	}
	if got := m.Marshal(); string(got) != string(g) {
		t.Fatalf("Marshal differs from the golden release.json:\n%s", got)
	}
	for _, a := range m.Assets {
		k, p, v := ClassifyAsset(a.Name)
		if k != a.Kind || p != a.Platform || v != a.Variant {
			t.Errorf("ClassifyAsset(%s) = %s %s %s, script says %s %s %s", a.Name, k, p, v, a.Kind, a.Platform, a.Variant)
		}
	}
}

// The signer adds the signed APK: in name order, classified, parsed back.
func TestAddSignedAPK(t *testing.T) {
	m, err := ParseManifest(goldenManifest(t))
	if err != nil {
		t.Fatal(err)
	}
	sha := strings.Repeat("c", 64)
	if err := m.AddAsset("pqvolt-android.apk", sha, 4242); err != nil {
		t.Fatal(err)
	}
	back, err := ParseManifest(m.Marshal())
	if err != nil {
		t.Fatal(err)
	}
	a, err := back.AppAsset("android", "signed")
	if err != nil || a.Name != "pqvolt-android.apk" || a.SHA256 != sha || a.Size != 4242 {
		t.Fatalf("%+v %v", a, err)
	}
	if _, err := back.AppAsset("ios", "unsigned"); err != nil {
		t.Fatal(err)
	}
	if err := m.AddAsset("pqvolt-android.apk", sha, 1); err == nil {
		t.Fatal("added twice")
	}
	for _, bad := range []struct {
		name, sha string
		size      int64
	}{{"../x", sha, 1}, {"x", "abc", 1}, {"x", sha, 0}} {
		if err := m.AddAsset(bad.name, bad.sha, bad.size); err == nil {
			t.Errorf("added %+v", bad)
		}
	}
}

// The Secure Enclave helper (U16): pqvolt-se-darwin-<arch> is a helper of
// darwin-<arch>, never a CLI binary; a release without one has none.
func TestHelperAsset(t *testing.T) {
	for name, want := range map[string][3]string{
		"pqvolt-se-darwin-arm64":     {KindHelper, "darwin-arm64", VariantSE},
		"pqvolt-se-darwin-amd64":     {KindHelper, "darwin-amd64", VariantSE},
		"pqvolt-se-linux-amd64":      {KindFile, "", ""},
		"pqvolt-se-darwin-arm64.exe": {KindFile, "", ""},
		"pqvolt-se":                  {KindFile, "", ""},
	} {
		if k, p, v := ClassifyAsset(name); [3]string{k, p, v} != want {
			t.Errorf("ClassifyAsset(%s) = %s %s %s, want %v", name, k, p, v, want)
		}
	}
	m, err := ParseManifest(goldenManifest(t))
	if err != nil {
		t.Fatal(err)
	}
	a, ok, err := m.HelperAsset("darwin-arm64")
	if err != nil || !ok || a.Name != "pqvolt-se-darwin-arm64" || len(a.SHA256) != 64 {
		t.Fatalf("HelperAsset(darwin-arm64) = %+v %v %v", a, ok, err)
	}
	if _, err := m.CLIAsset("darwin-arm64", VariantSE); err == nil {
		t.Error("CLIAsset picked the helper")
	}
	if _, ok, err := m.HelperAsset("linux-amd64"); ok || err != nil {
		t.Errorf("HelperAsset(linux-amd64) = %v %v, want none", ok, err)
	}
	// Listed as anything but a helper: refused when parsing.
	g := string(goldenManifest(t))
	bad := strings.Replace(g, `"name": "pqvolt-se-darwin-arm64", "kind": "helper"`, `"name": "pqvolt-se-darwin-arm64", "kind": "file"`, 1)
	if bad == g {
		t.Fatal("golden has no helper line")
	}
	if _, err := ParseManifest([]byte(bad)); err == nil {
		t.Error("accepted pqvolt-se-darwin-arm64 listed as a plain file")
	}
}
