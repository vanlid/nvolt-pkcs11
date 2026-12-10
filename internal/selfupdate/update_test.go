package selfupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// fakeSource serves releases from memory; files by URL.
type fakeSource struct {
	releases []Release
	files    map[string][]byte
	fetched  []string
}

func (f *fakeSource) Releases(context.Context) ([]Release, error) { return f.releases, nil }

func (f *fakeSource) Download(_ context.Context, url string, max int64, w io.Writer) error {
	f.fetched = append(f.fetched, url)
	b, ok := f.files[url]
	if !ok {
		return fmt.Errorf("404 %s", url)
	}
	if int64(len(b)) > max {
		return fmt.Errorf("larger than %d", max)
	}
	_, err := w.Write(b)
	return err
}

// addRelease publishes a release with a release.json listing one CLI binary
// per (platform, variant) in bins (name -> content). withJSON=false: an old
// release without release.json.
func (f *fakeSource) addRelease(tag, version string, withJSON bool, bins map[string][]byte, meta map[string][2]string) {
	if f.files == nil {
		f.files = map[string][]byte{}
	}
	rel := Release{Tag: tag, Name: version, HTMLURL: "https://example/releases/" + tag}
	var assets []Asset
	for name, body := range bins {
		url := "https://dl/" + tag + "/" + name
		f.files[url] = body
		rel.Assets = append(rel.Assets, ReleaseAsset{Name: name, URL: url, Size: int64(len(body))})
		sum := sha256.Sum256(body)
		assets = append(assets, Asset{Name: name, Kind: KindCLI, Platform: meta[name][0], Variant: meta[name][1], SHA256: hex.EncodeToString(sum[:])})
	}
	if withJSON {
		v, err := ParseVersion(version)
		if err != nil {
			panic(err)
		}
		b, _ := json.Marshal(manifestJSON{Schema: 1, Version: version, Channel: string(v.Channel), Family: string(v.Family()), Assets: assets})
		url := "https://dl/" + tag + "/release.json"
		f.files[url] = b
		rel.Assets = append(rel.Assets, ReleaseAsset{Name: "release.json", URL: url, Size: int64(len(b))})
	}
	f.releases = append(f.releases, rel)
}

var linuxBins = map[string][2]string{
	"pqvolt-linux-amd64":            {"linux-amd64", VariantPlain},
	"pqvolt-linux-amd64-tpm-static": {"linux-amd64", VariantTPMStatic},
}

func bins(tag string) map[string][]byte {
	return map[string][]byte{
		"pqvolt-linux-amd64":            []byte("plain " + tag),
		"pqvolt-linux-amd64-tpm-static": []byte("tpm " + tag),
	}
}

func newUpdater(t *testing.T, src Source, current, follow, variant string) *Updater {
	t.Helper()
	cur := mustParse(t, current)
	f, err := FollowChannel(cur, follow)
	if err != nil {
		t.Fatal(err)
	}
	return &Updater{Source: src, Current: cur, Follow: f, Platform: "linux-amd64", Variant: variant}
}

func TestCheckPicksNewestAllowedWithItsVariant(t *testing.T) {
	src := &fakeSource{}
	src.addRelease("v1.0.25.2-p11", "v1.0.25.2-p11", true, bins("p11"), linuxBins)
	src.addRelease("v1.0.25.3-rc1", "v1.0.25.3-rc1", true, bins("rc1"), linuxBins)
	src.addRelease("dev", "v1.0.25.3-dev.9.gabcdef0", true, bins("dev"), linuxBins)

	p, err := newUpdater(t, src, "v1.0.25.1-p11", "", VariantTPMStatic).Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !p.UpdateAvailable() || p.Manifest.Version.String() != "v1.0.25.2-p11" || p.Asset.Name != "pqvolt-linux-amd64-tpm-static" {
		t.Fatalf("plan = %+v", p)
	}
	if p.AssetURL != "https://dl/v1.0.25.2-p11/pqvolt-linux-amd64-tpm-static" {
		t.Fatalf("asset URL = %s", p.AssetURL)
	}

	p, err = newUpdater(t, src, "v1.0.25.1-p11", "rc", VariantPlain).Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if p.Manifest.Version.String() != "v1.0.25.3-rc1" || p.Asset.Name != "pqvolt-linux-amd64" {
		t.Fatalf("with rcs: plan = %+v", p)
	}

	// The rolling dev release: tag "dev", version in the title.
	p, err = newUpdater(t, src, "v1.0.25.3-dev.2.g1111111", "", VariantPlain).Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if p.Manifest.Version.String() != "v1.0.25.3-dev.9.gabcdef0" {
		t.Fatalf("dev: plan = %+v", p)
	}
}

func TestCheckUpToDate(t *testing.T) {
	src := &fakeSource{}
	src.addRelease("v1.0.25.2-p11", "v1.0.25.2-p11", true, bins("p11"), linuxBins)
	p, err := newUpdater(t, src, "v1.0.25.2-p11", "", VariantPlain).Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if p.UpdateAvailable() {
		t.Fatalf("same version offered: %+v", p)
	}
	if len(src.fetched) != 0 {
		t.Fatalf("fetched %v for no candidate", src.fetched)
	}
}

func TestCheckSkipsReleasesItCannotUse(t *testing.T) {
	src := &fakeSource{}
	// Oldest usable candidate.
	src.addRelease("v1.0.25.2-p11", "v1.0.25.2-p11", true, bins("p11"), linuxBins)
	// Newer, but published before release.json existed.
	src.addRelease("v1.0.25.3-p11", "v1.0.25.3-p11", false, bins("old"), linuxBins)
	// Newest, but its tpm-static build failed (best effort) and is missing.
	src.addRelease("v1.0.25.4-p11", "v1.0.25.4-p11", true,
		map[string][]byte{"pqvolt-linux-amd64": []byte("x")}, linuxBins)
	// A draft is never used.
	src.addRelease("v1.0.25.9-p11", "v1.0.25.9-p11", true, bins("draft"), linuxBins)
	src.releases[len(src.releases)-1].Draft = true

	p, err := newUpdater(t, src, "v1.0.25.1-p11", "", VariantTPMStatic).Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !p.UpdateAvailable() || p.Manifest.Version.String() != "v1.0.25.2-p11" {
		t.Fatalf("plan = %+v", p)
	}
	if len(p.Skipped) != 2 || !strings.Contains(p.Skipped[0], "v1.0.25.4-p11") || !strings.Contains(p.Skipped[0], "tpm-static") ||
		!strings.Contains(p.Skipped[1], "v1.0.25.3-p11") || !strings.Contains(p.Skipped[1], "release.json") {
		t.Fatalf("skipped = %q", p.Skipped)
	}
}

func TestCheckRefusesAMismatchedReleaseJSON(t *testing.T) {
	src := &fakeSource{}
	src.addRelease("v1.0.25.3-p11", "v1.0.25.3-p11", true, bins("p11"), linuxBins)
	// The tag says v1.0.25.3-p11, its release.json another version.
	src.files["https://dl/v1.0.25.3-p11/release.json"] = []byte(`{"schema": 1, "version": "v1.0.25.4-p11", "channel": "stable", "family": "release",
	  "assets": [{"name": "pqvolt-linux-amd64", "kind": "cli", "platform": "linux-amd64", "variant": "plain", "sha256": "` + strings.Repeat("a", 64) + `"}]}`)
	p, err := newUpdater(t, src, "v1.0.25.2-p11", "", VariantPlain).Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if p.UpdateAvailable() || len(p.Skipped) != 1 || !strings.Contains(p.Skipped[0], "v1.0.25.4-p11") {
		t.Fatalf("plan = %+v", p)
	}
}

func TestApplyReplacesTheBinary(t *testing.T) {
	src := &fakeSource{}
	src.addRelease("v1.0.25.3-p11", "v1.0.25.3-p11", true, bins("new"), linuxBins)
	p, err := newUpdater(t, src, "v1.0.25.2-p11", "", VariantPlain).Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	exe := filepath.Join(dir, "pqvolt")
	if err := os.WriteFile(exe, []byte("old binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Apply(context.Background(), src, p, exe); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(exe)
	if string(got) != "plain new" {
		t.Fatalf("exe = %q", got)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(exe); fi.Mode().Perm() != 0o755 {
			t.Fatalf("mode = %v", fi.Mode())
		}
	}
	assertOnly(t, dir, "pqvolt")
}

func TestApplyRefusesABadDigest(t *testing.T) {
	src := &fakeSource{}
	src.addRelease("v1.0.25.3-p11", "v1.0.25.3-p11", true, bins("new"), linuxBins)
	p, err := newUpdater(t, src, "v1.0.25.2-p11", "", VariantPlain).Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// The download is not what release.json says (tampered or swapped asset).
	src.files[p.AssetURL] = []byte("evil")
	dir := t.TempDir()
	exe := filepath.Join(dir, "pqvolt")
	if err := os.WriteFile(exe, []byte("old binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	err = Apply(context.Background(), src, p, exe)
	if err == nil || !strings.Contains(err.Error(), "sha256") {
		t.Fatalf("err = %v", err)
	}
	got, _ := os.ReadFile(exe)
	if string(got) != "old binary" {
		t.Fatalf("exe changed to %q", got)
	}
	assertOnly(t, dir, "pqvolt")
}

func TestApplyRefusesAnUnwritableDir(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs unix permissions and a non-root user")
	}
	src := &fakeSource{}
	src.addRelease("v1.0.25.3-p11", "v1.0.25.3-p11", true, bins("new"), linuxBins)
	p, err := newUpdater(t, src, "v1.0.25.2-p11", "", VariantPlain).Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	exe := filepath.Join(dir, "pqvolt")
	if err := os.WriteFile(exe, []byte("old binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
	err = Apply(context.Background(), src, p, exe)
	if !errors.Is(err, ErrNotWritable) || !strings.Contains(err.Error(), dir) {
		t.Fatalf("err = %v, want ErrNotWritable naming %s", err, dir)
	}
	for _, u := range src.fetched {
		if u == p.AssetURL {
			t.Fatal("downloaded although the install dir is not writable")
		}
	}
}

func TestApplyWithoutPlan(t *testing.T) {
	if err := Apply(context.Background(), &fakeSource{}, &Plan{}, filepath.Join(t.TempDir(), "pqvolt")); err == nil {
		t.Fatal("Apply without an update did not fail")
	}
}

func assertOnly(t *testing.T, dir string, names ...string) {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range ents {
		got = append(got, e.Name())
	}
	if strings.Join(got, ",") != strings.Join(names, ",") {
		t.Fatalf("%s holds %v, want %v", dir, got, names)
	}
}

// Only the rolling dev release (tag "dev") is read by its title, and only as
// a dev version: another tag that is not a version, or a "dev" release titled
// like a stable release, is not a candidate.
func TestCheckReadsOnlyTheDevReleaseByTitle(t *testing.T) {
	src := &fakeSource{}
	src.addRelease("not-a-version", "v1.0.99.1-p11", true, bins("odd"), linuxBins)
	src.addRelease("dev", "v1.0.99.2-p11", true, bins("devstable"), linuxBins)
	p, err := newUpdater(t, src, "v1.0.25.2-p11", "", VariantPlain).Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if p.UpdateAvailable() {
		t.Fatalf("picked %s from a release that is not a version tag", p.Manifest.Version)
	}
}

// The new binary keeps the old one's permissions (no execute bit added for
// group/others), and a binary that cannot be stat'ed is not replaced.
func TestApplyKeepsPermissionsAndNeedsTheOldBinary(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permissions")
	}
	src := &fakeSource{}
	src.addRelease("v1.0.25.3-p11", "v1.0.25.3-p11", true, bins("new"), linuxBins)
	p, err := newUpdater(t, src, "v1.0.25.2-p11", "", VariantPlain).Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	exe := filepath.Join(dir, "pqvolt")
	if err := os.WriteFile(exe, []byte("old binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Apply(context.Background(), src, p, exe); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(exe); fi.Mode().Perm() != 0o700 {
		t.Fatalf("mode = %v, want 0700", fi.Mode())
	}

	missing := filepath.Join(dir, "gone")
	if err := Apply(context.Background(), src, p, missing); err == nil {
		t.Fatal("Apply created a binary that did not exist")
	}
	if _, err := os.Stat(missing); err == nil {
		t.Fatal("missing binary was created")
	}
	assertOnly(t, dir, "pqvolt")
}
