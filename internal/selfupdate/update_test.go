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

// fakeVerifier accepts what attested holds (digest -> want) and records
// every call.
type fakeVerifier struct {
	attested map[string]Want
	calls    []string
}

func (v *fakeVerifier) Verify(_ context.Context, digest string, want Want) error {
	v.calls = append(v.calls, want.Ref+" "+digest[:8])
	if got, ok := v.attested[digest]; ok && got == want {
		return nil
	}
	return fmt.Errorf("%w (fake)", ErrNotAttested)
}

func (v *fakeVerifier) attest(b []byte, w Want) {
	if v.attested == nil {
		v.attested = map[string]Want{}
	}
	sum := sha256.Sum256(b)
	v.attested[hex.EncodeToString(sum[:])] = w
}

func commitOf(n int) string { return fmt.Sprintf("%040x", n) }

// rel describes a release for addRelease.
type rel struct {
	tag, base string
	n         int
	noJSON    bool
	bins      map[string][]byte
	noAttest  bool // nothing attested (release.json nor binaries)
}

// addRelease publishes a release with a schema-2 release.json listing one
// CLI binary per (platform, variant) and attests (fake) release.json for its
// tag and the binaries for develop, as release.yml does.
func (f *fakeSource) addRelease(v *fakeVerifier, r rel) {
	if f.files == nil {
		f.files = map[string][]byte{}
	}
	ch, _, ok := ParseTag(r.tag)
	if !ok {
		ch = Stable
	}
	commit := commitOf(r.n)
	rl := Release{Tag: r.tag, HTMLURL: "https://example/releases/" + r.tag}
	var assets []Asset
	for name, body := range r.bins {
		url := "https://dl/" + r.tag + "/" + name
		f.files[url] = body
		rl.Assets = append(rl.Assets, ReleaseAsset{Name: name, URL: url, Size: int64(len(body))})
		sum := sha256.Sum256(body)
		assets = append(assets, Asset{Name: name, Kind: KindCLI, Platform: linuxBins[name][0], Variant: linuxBins[name][1], SHA256: hex.EncodeToString(sum[:])})
		if !r.noAttest {
			v.attest(body, Want{Ref: DevelopRef, Commit: commit})
		}
	}
	if !r.noJSON {
		b, _ := json.Marshal(manifestJSON{Schema: 2, Release: r.tag, Channel: string(ch), Base: r.base, Build: r.n, Commit: commit, Assets: assets})
		url := "https://dl/" + r.tag + "/release.json"
		f.files[url] = b
		rl.Assets = append(rl.Assets, ReleaseAsset{Name: "release.json", URL: url, Size: int64(len(b))})
		if !r.noAttest {
			ref := DevelopRef
			if ch != Dev {
				ref = "refs/tags/" + r.tag
			}
			v.attest(b, Want{Ref: ref, Commit: commit})
		}
	}
	f.releases = append(f.releases, rl)
}

var linuxBins = map[string][2]string{
	"pqvolt-linux-amd64":            {"linux-amd64", VariantPlain},
	"pqvolt-linux-amd64-tpm-static": {"linux-amd64", VariantTPMStatic},
}

// bins: the build's binaries; the same build (n) gives the same bytes in
// every release it is promoted to.
func bins(n int) map[string][]byte {
	return map[string][]byte{
		"pqvolt-linux-amd64":            []byte(fmt.Sprintf("plain build %d", n)),
		"pqvolt-linux-amd64-tpm-static": []byte(fmt.Sprintf("tpm build %d", n)),
	}
}

func newUpdater(t *testing.T, src Source, v Verifier, base string, n int, fam Family, setting Channel, variant string) *Updater {
	t.Helper()
	return &Updater{Source: src, Verifier: v, Current: mustBuild(t, base, fmt.Sprint(n), commitOf(n)),
		Family: fam, Setting: setting, Platform: "linux-amd64", Variant: variant}
}

// Three releases of a promotion history: the dev build 30, its rc (build 20)
// and an older stable (build 10).
func history(t *testing.T) (*fakeSource, *fakeVerifier) {
	t.Helper()
	src, v := &fakeSource{}, &fakeVerifier{}
	src.addRelease(v, rel{tag: "v1.0.25.2-p11", base: "1.0.25.2", n: 10, bins: bins(10)})
	src.addRelease(v, rel{tag: "v1.0.25.3-rc1", base: "1.0.25.3", n: 20, bins: bins(20)})
	src.addRelease(v, rel{tag: "dev", base: "1.0.25.3", n: 30, bins: bins(30)})
	return src, v
}

func TestCheckFollowsFamilyAndChannel(t *testing.T) {
	src, v := history(t)
	ctx := context.Background()
	for _, tc := range []struct {
		name    string
		fam     Family
		setting Channel
		variant string
		want    string // release tag, "" = up to date
	}{
		{"stable takes the stable", FamilyRelease, Stable, VariantTPMStatic, "v1.0.25.2-p11"},
		{"rc setting takes the rc", FamilyRelease, RC, VariantPlain, "v1.0.25.3-rc1"},
		{"dev family takes dev", FamilyDev, Stable, VariantPlain, "dev"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := newUpdater(t, src, v, "1.0.25.1", 5, tc.fam, tc.setting, tc.variant).Check(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if !p.UpdateAvailable() || p.Release.Tag != tc.want {
				t.Fatalf("plan = %+v", p)
			}
			a, _ := p.Manifest.CLIAsset("linux-amd64", tc.variant)
			if p.Asset != a || p.AssetURL != "https://dl/"+tc.want+"/"+a.Name {
				t.Fatalf("asset %+v url %s", p.Asset, p.AssetURL)
			}
		})
	}
}

// Never a downgrade, never the same build: an rc user on build 20 does not
// get the older stable, and a release user never gets dev.
func TestCheckNoDowngradeNoSameBuild(t *testing.T) {
	src, v := history(t)
	for _, tc := range []struct {
		fam     Family
		setting Channel
		base    string
		n       int
	}{
		{FamilyRelease, RC, "1.0.25.3", 20},
		{FamilyRelease, Stable, "1.0.25.3", 20},
		{FamilyRelease, Stable, "1.0.25.2", 10},
		{FamilyDev, Stable, "1.0.25.3", 30},
		{FamilyDev, Stable, "1.0.25.3", 31},
	} {
		p, err := newUpdater(t, src, v, tc.base, tc.n, tc.fam, tc.setting, VariantPlain).Check(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if p.UpdateAvailable() {
			t.Errorf("%s/%s at %s build %d: offered %s", tc.fam, tc.setting, tc.base, tc.n, p.Release.Tag)
		}
	}
}

// Promoting rc1 to stable re-publishes the same build: an rc user is then up
// to date, a stable user on an older build gets the stable (not the rc,
// whatever the listing order).
func TestCheckPromotedStableIsTheSameBuild(t *testing.T) {
	src, v := &fakeSource{}, &fakeVerifier{}
	src.addRelease(v, rel{tag: "v1.0.25.3", base: "1.0.25.3", n: 20, bins: bins(20)})
	src.addRelease(v, rel{tag: "v1.0.25.3-rc1", base: "1.0.25.3", n: 20, bins: bins(20)})
	p, err := newUpdater(t, src, v, "1.0.25.3", 20, FamilyRelease, RC, VariantPlain).Check(context.Background())
	if err != nil || p.UpdateAvailable() {
		t.Fatalf("rc user on the promoted build: %+v %v", p, err)
	}
	p, err = newUpdater(t, src, v, "1.0.25.2", 10, FamilyRelease, RC, VariantPlain).Check(context.Background())
	if err != nil || p.Release.Tag != "v1.0.25.3" {
		t.Fatalf("older rc user: %+v %v", p, err)
	}
}

func TestCheckSkipsReleasesItCannotUse(t *testing.T) {
	src, v := &fakeSource{}, &fakeVerifier{}
	src.addRelease(v, rel{tag: "v1.0.25.2", base: "1.0.25.2", n: 10, bins: bins(10)})
	// Newer, but published before release.json existed.
	src.addRelease(v, rel{tag: "v1.0.25.3", base: "1.0.25.3", n: 20, bins: bins(20), noJSON: true})
	// Newest, but its tpm-static build failed (best effort) and is missing.
	src.addRelease(v, rel{tag: "v1.0.25.4", base: "1.0.25.4", n: 30, bins: map[string][]byte{"pqvolt-linux-amd64": []byte("x")}})
	// A draft is never used; not a release tag, never read.
	src.addRelease(v, rel{tag: "v1.0.25.9", base: "1.0.25.9", n: 90, bins: bins(90)})
	src.releases[len(src.releases)-1].Draft = true
	src.addRelease(v, rel{tag: "nightly", base: "1.0.99", n: 99, bins: bins(99)})

	p, err := newUpdater(t, src, v, "1.0.25.1", 5, FamilyRelease, Stable, VariantTPMStatic).Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !p.UpdateAvailable() || p.Release.Tag != "v1.0.25.2" {
		t.Fatalf("plan = %+v", p)
	}
	got := strings.Join(p.Skipped, "\n")
	if len(p.Skipped) != 2 || !strings.Contains(got, "v1.0.25.4: ") || !strings.Contains(got, "tpm-static") ||
		!strings.Contains(got, "v1.0.25.3: no release.json") {
		t.Fatalf("skipped = %q", p.Skipped)
	}
	for _, u := range src.fetched {
		if strings.Contains(u, "nightly") || strings.Contains(u, "v1.0.25.9") {
			t.Fatalf("read %s", u)
		}
	}
}

// Older bases are not even read.
func TestCheckReadsNoOlderBase(t *testing.T) {
	src, v := history(t)
	p, err := newUpdater(t, src, v, "1.0.25.3", 25, FamilyRelease, RC, VariantPlain).Check(context.Background())
	if err != nil || p.UpdateAvailable() {
		t.Fatalf("%+v %v", p, err)
	}
	for _, u := range src.fetched {
		if strings.Contains(u, "v1.0.25.2") {
			t.Fatalf("read %s", u)
		}
	}
}

func TestCheckRefusesAMismatchedReleaseJSON(t *testing.T) {
	src, v := &fakeSource{}, &fakeVerifier{}
	src.addRelease(v, rel{tag: "v1.0.25.3", base: "1.0.25.3", n: 20, bins: bins(20)})
	src.addRelease(v, rel{tag: "v1.0.25.4", base: "1.0.25.4", n: 30, bins: bins(30)})
	// The v1.0.25.4 release carries v1.0.25.3's release.json.
	src.files["https://dl/v1.0.25.4/release.json"] = src.files["https://dl/v1.0.25.3/release.json"]
	p, err := newUpdater(t, src, v, "1.0.25.2", 10, FamilyRelease, Stable, VariantPlain).Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if p.Release.Tag != "v1.0.25.3" || len(p.Skipped) != 1 || !strings.Contains(p.Skipped[0], "is for v1.0.25.3") {
		t.Fatalf("plan = %+v", p)
	}
}

// The pick's release.json must be attested by the tag's run at its commit:
// otherwise an error, never a fall back to an older release.
func TestCheckRefusesAnUnattestedReleaseJSON(t *testing.T) {
	ctx := context.Background()
	src, v := &fakeSource{}, &fakeVerifier{}
	src.addRelease(v, rel{tag: "v1.0.25.2", base: "1.0.25.2", n: 10, bins: bins(10)})
	src.addRelease(v, rel{tag: "v1.0.25.3", base: "1.0.25.3", n: 20, bins: bins(20), noAttest: true})
	_, err := newUpdater(t, src, v, "1.0.25.1", 5, FamilyRelease, Stable, VariantPlain).Check(ctx)
	if !errors.Is(err, ErrNotAttested) || !strings.Contains(err.Error(), "v1.0.25.3") {
		t.Fatalf("err = %v", err)
	}
	// Attested, but by develop (a tag's release.json comes from the tag run).
	src2, v2 := &fakeSource{}, &fakeVerifier{}
	src2.addRelease(v2, rel{tag: "v1.0.25.3", base: "1.0.25.3", n: 20, bins: bins(20)})
	v2.attest(src2.files["https://dl/v1.0.25.3/release.json"], Want{Ref: DevelopRef, Commit: commitOf(20)})
	if _, err := newUpdater(t, src2, v2, "1.0.25.1", 5, FamilyRelease, Stable, VariantPlain).Check(ctx); !errors.Is(err, ErrNotAttested) {
		t.Fatalf("develop-attested tag release.json: %v", err)
	}
	if _, err := (&Updater{Source: src2}).Check(ctx); err == nil {
		t.Fatal("no verifier accepted")
	}
}

func applyPlan(t *testing.T) (*fakeSource, *fakeVerifier, *Plan) {
	t.Helper()
	src, v := &fakeSource{}, &fakeVerifier{}
	src.addRelease(v, rel{tag: "v1.0.25.3", base: "1.0.25.3", n: 20, bins: bins(20)})
	p, err := newUpdater(t, src, v, "1.0.25.2", 10, FamilyRelease, Stable, VariantPlain).Check(context.Background())
	if err != nil || !p.UpdateAvailable() {
		t.Fatalf("%+v %v", p, err)
	}
	return src, v, p
}

func oldExe(t *testing.T, mode os.FileMode) (string, string) {
	t.Helper()
	dir := t.TempDir()
	exe := filepath.Join(dir, "pqvolt")
	if err := os.WriteFile(exe, []byte("old binary"), mode); err != nil {
		t.Fatal(err)
	}
	return dir, exe
}

func TestApplyReplacesTheBinary(t *testing.T) {
	src, v, p := applyPlan(t)
	dir, exe := oldExe(t, 0o755)
	if err := Apply(context.Background(), src, v, p, exe); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(exe)
	if string(got) != "plain build 20" {
		t.Fatalf("exe = %q", got)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(exe); fi.Mode().Perm() != 0o755 {
			t.Fatalf("mode = %v", fi.Mode())
		}
	}
	// The binary's attestation was checked for develop at the release commit.
	if last := v.calls[len(v.calls)-1]; !strings.HasPrefix(last, DevelopRef+" "+p.Asset.SHA256[:8]) {
		t.Fatalf("verifier calls %v", v.calls)
	}
	assertOnly(t, dir, "pqvolt")
}

// A binary attested only by a tag run (not built once on develop) or not at
// all is not downloaded.
func TestApplyRefusesAnUnattestedBinary(t *testing.T) {
	src, v, p := applyPlan(t)
	v.attested[p.Asset.SHA256] = Want{Ref: "refs/tags/v1.0.25.3", Commit: commitOf(20)}
	dir, exe := oldExe(t, 0o755)
	err := Apply(context.Background(), src, v, p, exe)
	if !errors.Is(err, ErrNotAttested) {
		t.Fatalf("err = %v", err)
	}
	for _, u := range src.fetched {
		if u == p.AssetURL {
			t.Fatal("downloaded an unattested binary")
		}
	}
	got, _ := os.ReadFile(exe)
	if string(got) != "old binary" {
		t.Fatalf("exe changed to %q", got)
	}
	assertOnly(t, dir, "pqvolt")
	if err := Apply(context.Background(), src, nil, p, exe); err == nil {
		t.Fatal("no verifier accepted")
	}
}

func TestApplyRefusesABadDigest(t *testing.T) {
	src, v, p := applyPlan(t)
	// The download is not what release.json says (tampered or swapped asset).
	src.files[p.AssetURL] = []byte("evil")
	dir, exe := oldExe(t, 0o755)
	err := Apply(context.Background(), src, v, p, exe)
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
	src, v, p := applyPlan(t)
	dir, exe := oldExe(t, 0o755)
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
	err := Apply(context.Background(), src, v, p, exe)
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
	if err := Apply(context.Background(), &fakeSource{}, &fakeVerifier{}, &Plan{}, filepath.Join(t.TempDir(), "pqvolt")); err == nil {
		t.Fatal("Apply without an update did not fail")
	}
}

// The new binary keeps the old one's permissions (no execute bit added for
// group/others), and a binary that cannot be stat'ed is not replaced.
func TestApplyKeepsPermissionsAndNeedsTheOldBinary(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permissions")
	}
	src, v, p := applyPlan(t)
	dir, exe := oldExe(t, 0o700)
	if err := Apply(context.Background(), src, v, p, exe); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(exe); fi.Mode().Perm() != 0o700 {
		t.Fatalf("mode = %v, want 0700", fi.Mode())
	}
	missing := filepath.Join(dir, "gone")
	if err := Apply(context.Background(), src, v, p, missing); err == nil {
		t.Fatal("Apply created a binary that did not exist")
	}
	if _, err := os.Stat(missing); err == nil {
		t.Fatal("missing binary was created")
	}
	assertOnly(t, dir, "pqvolt")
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
