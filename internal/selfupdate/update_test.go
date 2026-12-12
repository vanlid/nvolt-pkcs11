package selfupdate

import (
	"bytes"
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
	"sort"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/release"
	"github.com/iluxav/nvolt/pkg/core/sign"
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

// TEST-ONLY signing keys (fixed seeds; never trusted by a real build).
var (
	testReleaseKey = mustTestKey(0x11)
	testDevKey     = mustTestKey(0x22)
	testOtherKey   = mustTestKey(0x33)
)

func mustTestKey(b byte) *sign.PrivateKey {
	k, err := sign.NewKeyFromSeed(bytes.Repeat([]byte{b}, sign.SeedSize))
	if err != nil {
		panic(err)
	}
	return k
}

func trust(ks ...*sign.PrivateKey) []sign.PublicKey {
	var out []sign.PublicKey
	for _, k := range ks {
		out = append(out, k.Public())
	}
	return out
}

func mustBuild(t *testing.T, base, n, commit string) release.Build {
	b, err := release.ParseBuild(base, n, commit)
	if err != nil {
		panic(err)
	}
	return b
}

func commitOf(n int) string { return fmt.Sprintf("%040x", n) }

// rel describes a release for addRelease.
type rel struct {
	tag, base string
	n         int
	noJSON    bool
	bins      map[string][]byte
	noSig     bool             // release.json without release.json.sig
	signer    *sign.PrivateKey // nil: testDevKey for dev, else testReleaseKey
}

// addRelease publishes a release with a schema-2 release.json listing one
// CLI binary per (platform, variant) and its release.json.sig, as release.yml
// and the signer do.
func (f *fakeSource) addRelease(r rel) {
	if f.files == nil {
		f.files = map[string][]byte{}
	}
	ch, _, ok := release.ParseTag(r.tag)
	if !ok {
		ch = release.Stable
	}
	commit := commitOf(r.n)
	rl := Release{Tag: r.tag, HTMLURL: "https://example/releases/" + r.tag}
	var assets []release.Asset
	for name, body := range r.bins {
		url := "https://dl/" + r.tag + "/" + name
		f.files[url] = body
		rl.Assets = append(rl.Assets, ReleaseAsset{Name: name, URL: url, Size: int64(len(body))})
		sum := sha256.Sum256(body)
		kind, platform, variant := release.ClassifyAsset(name)
		assets = append(assets, release.Asset{Name: name, Kind: kind, Platform: platform, Variant: variant, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(body))})
	}
	if !r.noJSON {
		sort.Slice(assets, func(i, j int) bool { return assets[i].Name < assets[j].Name })
		b := (&release.Manifest{Release: r.tag, Channel: ch, Build: mustBuild(nil, r.base, fmt.Sprint(r.n), commit), Assets: assets}).Marshal()
		url := "https://dl/" + r.tag + "/release.json"
		f.files[url] = b
		rl.Assets = append(rl.Assets, ReleaseAsset{Name: "release.json", URL: url, Size: int64(len(b))})
		if !r.noSig {
			k := r.signer
			if k == nil {
				k = testReleaseKey
				if ch == release.Dev {
					k = testDevKey
				}
			}
			sig, err := release.SignReleaseJSON(k, b)
			if err != nil {
				panic(err)
			}
			f.files[url+".sig"] = sig
			rl.Assets = append(rl.Assets, ReleaseAsset{Name: release.SigName, URL: url + ".sig", Size: int64(len(sig))})
		}
	}
	f.releases = append(f.releases, rl)
}

// bins: the build's binaries; the same build (n) gives the same bytes in
// every release it is promoted to.
func bins(n int) map[string][]byte {
	return map[string][]byte{
		"pqvolt-linux-amd64":            []byte(fmt.Sprintf("plain build %d", n)),
		"pqvolt-linux-amd64-tpm-static": []byte(fmt.Sprintf("tpm build %d", n)),
	}
}

func newUpdater(t *testing.T, src Source, base string, n int, fam release.Family, setting release.Channel, variant string) *Updater {
	t.Helper()
	keys := trust(testReleaseKey)
	if fam == release.FamilyDev {
		keys = trust(testDevKey)
	}
	return &Updater{Source: src, Keys: keys, Current: mustBuild(t, base, fmt.Sprint(n), commitOf(n)),
		Family: fam, Setting: setting, Platform: "linux-amd64", Variant: variant}
}

// Three releases of a promotion history: the dev build 30, its rc (build 20)
// and an older stable (build 10).
func history(t *testing.T) *fakeSource {
	t.Helper()
	src := &fakeSource{}
	src.addRelease(rel{tag: "v1.0.25.2-p11", base: "1.0.25.2", n: 10, bins: bins(10)})
	src.addRelease(rel{tag: "v1.0.25.3-rc1", base: "1.0.25.3", n: 20, bins: bins(20)})
	src.addRelease(rel{tag: "dev", base: "1.0.25.3", n: 30, bins: bins(30)})
	return src
}

func TestCheckFollowsFamilyAndChannel(t *testing.T) {
	src := history(t)
	ctx := context.Background()
	for _, tc := range []struct {
		name    string
		fam     release.Family
		setting release.Channel
		variant string
		want    string // release tag, "" = up to date
	}{
		{"stable takes the stable", release.FamilyRelease, release.Stable, release.VariantTPMStatic, "v1.0.25.2-p11"},
		{"rc setting takes the rc", release.FamilyRelease, release.RC, release.VariantPlain, "v1.0.25.3-rc1"},
		{"dev family takes dev", release.FamilyDev, release.Stable, release.VariantPlain, "dev"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := newUpdater(t, src, "1.0.25.1", 5, tc.fam, tc.setting, tc.variant).Check(ctx)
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
	src := history(t)
	for _, tc := range []struct {
		fam     release.Family
		setting release.Channel
		base    string
		n       int
	}{
		{release.FamilyRelease, release.RC, "1.0.25.3", 20},
		{release.FamilyRelease, release.Stable, "1.0.25.3", 20},
		{release.FamilyRelease, release.Stable, "1.0.25.2", 10},
		{release.FamilyDev, release.Stable, "1.0.25.3", 30},
		{release.FamilyDev, release.Stable, "1.0.25.3", 31},
	} {
		p, err := newUpdater(t, src, tc.base, tc.n, tc.fam, tc.setting, release.VariantPlain).Check(context.Background())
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
	src := &fakeSource{}
	src.addRelease(rel{tag: "v1.0.25.3", base: "1.0.25.3", n: 20, bins: bins(20)})
	src.addRelease(rel{tag: "v1.0.25.3-rc1", base: "1.0.25.3", n: 20, bins: bins(20)})
	p, err := newUpdater(t, src, "1.0.25.3", 20, release.FamilyRelease, release.RC, release.VariantPlain).Check(context.Background())
	if err != nil || p.UpdateAvailable() {
		t.Fatalf("rc user on the promoted build: %+v %v", p, err)
	}
	p, err = newUpdater(t, src, "1.0.25.2", 10, release.FamilyRelease, release.RC, release.VariantPlain).Check(context.Background())
	if err != nil || p.Release.Tag != "v1.0.25.3" {
		t.Fatalf("older rc user: %+v %v", p, err)
	}
}

func TestCheckSkipsReleasesItCannotUse(t *testing.T) {
	src := &fakeSource{}
	src.addRelease(rel{tag: "v1.0.25.2", base: "1.0.25.2", n: 10, bins: bins(10)})
	// Newer, but published before release.json existed.
	src.addRelease(rel{tag: "v1.0.25.3", base: "1.0.25.3", n: 20, bins: bins(20), noJSON: true})
	// Newest, but its tpm-static build failed (best effort) and is missing.
	src.addRelease(rel{tag: "v1.0.25.4", base: "1.0.25.4", n: 30, bins: map[string][]byte{"pqvolt-linux-amd64": []byte("x")}})
	// A draft is never used; not a release tag, never read.
	src.addRelease(rel{tag: "v1.0.25.9", base: "1.0.25.9", n: 90, bins: bins(90)})
	src.releases[len(src.releases)-1].Draft = true
	src.addRelease(rel{tag: "nightly", base: "1.0.99", n: 99, bins: bins(99)})

	p, err := newUpdater(t, src, "1.0.25.1", 5, release.FamilyRelease, release.Stable, release.VariantTPMStatic).Check(context.Background())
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
	src := history(t)
	p, err := newUpdater(t, src, "1.0.25.3", 25, release.FamilyRelease, release.RC, release.VariantPlain).Check(context.Background())
	if err != nil || p.UpdateAvailable() {
		t.Fatalf("%+v %v", p, err)
	}
	for _, u := range src.fetched {
		if strings.Contains(u, "v1.0.25.2") {
			t.Fatalf("read %s", u)
		}
	}
}

// A signed release.json moved to another release is refused, for the whole
// check (no fall back to the older release).
func TestCheckRefusesAMovedReleaseJSON(t *testing.T) {
	src := &fakeSource{}
	src.addRelease(rel{tag: "v1.0.25.3", base: "1.0.25.3", n: 20, bins: bins(20)})
	src.addRelease(rel{tag: "v1.0.25.4", base: "1.0.25.4", n: 30, bins: bins(30)})
	// v1.0.25.4 carries v1.0.25.3's release.json and its (valid) signature.
	src.files["https://dl/v1.0.25.4/release.json"] = src.files["https://dl/v1.0.25.3/release.json"]
	src.files["https://dl/v1.0.25.4/release.json.sig"] = src.files["https://dl/v1.0.25.3/release.json.sig"]
	_, err := newUpdater(t, src, "1.0.25.2", 10, release.FamilyRelease, release.Stable, release.VariantPlain).Check(context.Background())
	if err == nil || !strings.Contains(err.Error(), "release v1.0.25.4: its signed release.json is for v1.0.25.3") {
		t.Fatalf("err = %v", err)
	}
}

// Every way release.json.sig can be wrong fails the check (fail closed,
// never an older release), and the release.json fields are not used.
func TestCheckRefusesABadSignature(t *testing.T) {
	ctx := context.Background()
	const url = "https://dl/v1.0.25.3/release.json"
	for _, tc := range []struct {
		name string
		r    rel
		edit func(src *fakeSource)
		want string
	}{
		{"no signature", rel{noSig: true}, nil, "no release.json.sig"},
		{"unknown key", rel{signer: testOtherKey}, nil, "does not trust"},
		{"dev key on a release", rel{signer: testDevKey}, nil, "does not trust"},
		{"tampered release.json", rel{}, func(src *fakeSource) {
			b := bytes.Clone(src.files[url])
			b[len(b)/2] ^= 1
			src.files[url] = b
		}, "does not verify"},
		{"one half missing", rel{}, func(src *fakeSource) {
			src.files[url+".sig"] = editSig(t, src.files[url+".sig"], func(j map[string]string) { j["mldsa65"] = "" })
		}, "malformed"},
		{"other label", rel{}, func(src *fakeSource) {
			src.files[url+".sig"] = editSig(t, src.files[url+".sig"], func(j map[string]string) { j["label"] = "pqvolt/release-json/v2" })
		}, "label"},
		{"unknown format", rel{}, func(src *fakeSource) {
			src.files[url+".sig"] = editSig(t, src.files[url+".sig"], func(j map[string]string) { j["format"] = "pqvolt-release-sig/v2" })
		}, "format"},
		{"empty signature file", rel{}, func(src *fakeSource) { src.files[url+".sig"] = nil }, "empty"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := &fakeSource{}
			src.addRelease(rel{tag: "v1.0.25.2", base: "1.0.25.2", n: 10, bins: bins(10)})
			r := tc.r
			r.tag, r.base, r.n, r.bins = "v1.0.25.3", "1.0.25.3", 20, bins(20)
			src.addRelease(r)
			if tc.edit != nil {
				tc.edit(src)
			}
			p, err := newUpdater(t, src, "1.0.25.1", 5, release.FamilyRelease, release.Stable, release.VariantPlain).Check(ctx)
			if !errors.Is(err, release.ErrBadReleaseSig) || !strings.Contains(err.Error(), "v1.0.25.3") || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("plan %+v err = %v, want %q", p, err, tc.want)
			}
		})
	}
	// No trusted key at all.
	src := history(t)
	if _, err := (&Updater{Source: src}).Check(ctx); err == nil {
		t.Fatal("no keys accepted")
	}
}

// pqvolt-dev trusts the dev key only: a dev release signed with the release
// key is refused, and the release family never reads the dev release.
func TestCheckFamiliesTrustTheirOwnKey(t *testing.T) {
	src := &fakeSource{}
	src.addRelease(rel{tag: "dev", base: "1.0.25.3", n: 30, bins: bins(30), signer: testReleaseKey})
	_, err := newUpdater(t, src, "1.0.25.3", 20, release.FamilyDev, release.Stable, release.VariantPlain).Check(context.Background())
	if !errors.Is(err, release.ErrBadReleaseSig) {
		t.Fatalf("dev release signed by the release key: %v", err)
	}
	u := newUpdater(t, src, "1.0.25.3", 20, release.FamilyDev, release.Stable, release.VariantPlain)
	u.Keys = trust(testReleaseKey, testDevKey) // even a merged list: the key must be the signer's
	if p, err := u.Check(context.Background()); err != nil || !p.UpdateAvailable() {
		t.Fatalf("%+v %v", p, err)
	}
	src.fetched = nil
	p, err := newUpdater(t, src, "1.0.25.2", 10, release.FamilyRelease, release.RC, release.VariantPlain).Check(context.Background())
	if err != nil || p.UpdateAvailable() || len(src.fetched) != 0 {
		t.Fatalf("release family read the dev release: %+v %v %v", p, err, src.fetched)
	}
}

// editSig rewrites fields of a release.json.sig.
func editSig(t *testing.T, b []byte, f func(map[string]string)) []byte {
	t.Helper()
	var j map[string]string
	if err := json.Unmarshal(b, &j); err != nil {
		t.Fatal(err)
	}
	f(j)
	out, err := json.Marshal(j)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func applyPlan(t *testing.T) (*fakeSource, *Plan) {
	t.Helper()
	src := &fakeSource{}
	src.addRelease(rel{tag: "v1.0.25.3", base: "1.0.25.3", n: 20, bins: bins(20)})
	p, err := newUpdater(t, src, "1.0.25.2", 10, release.FamilyRelease, release.Stable, release.VariantPlain).Check(context.Background())
	if err != nil || !p.UpdateAvailable() {
		t.Fatalf("%+v %v", p, err)
	}
	return src, p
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
	src, p := applyPlan(t)
	dir, exe := oldExe(t, 0o755)
	if _, err := Apply(context.Background(), src, p, exe); err != nil {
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
	assertOnlyOld(t, dir, runtime.GOOS == "windows", "pqvolt")
}

func TestApplyRefusesABadDigest(t *testing.T) {
	src, p := applyPlan(t)
	// The download is not what release.json says (tampered or swapped asset).
	src.files[p.AssetURL] = bytes.Repeat([]byte("e"), int(p.Asset.Size))
	dir, exe := oldExe(t, 0o755)
	_, err := Apply(context.Background(), src, p, exe)
	if err == nil || !strings.Contains(err.Error(), "sha256") {
		t.Fatalf("err = %v", err)
	}
	got, _ := os.ReadFile(exe)
	if string(got) != "old binary" {
		t.Fatalf("exe changed to %q", got)
	}
	assertOnly(t, dir, "pqvolt")
}

// A download shorter or longer than release.json's size is refused.
func TestApplyRefusesAnotherSize(t *testing.T) {
	for _, body := range []string{"short", "plain build 20 and more"} {
		src, p := applyPlan(t)
		src.files[p.AssetURL] = []byte(body)
		dir, exe := oldExe(t, 0o755)
		if _, err := Apply(context.Background(), src, p, exe); err == nil {
			t.Fatalf("%q installed", body)
		}
		got, _ := os.ReadFile(exe)
		if string(got) != "old binary" {
			t.Fatalf("exe changed to %q", got)
		}
		assertOnly(t, dir, "pqvolt")
	}
}

func TestApplyRefusesAnUnwritableDir(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs unix permissions and a non-root user")
	}
	src, p := applyPlan(t)
	dir, exe := oldExe(t, 0o755)
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
	_, err := Apply(context.Background(), src, p, exe)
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
	if _, err := Apply(context.Background(), &fakeSource{}, &Plan{}, filepath.Join(t.TempDir(), "pqvolt")); err == nil {
		t.Fatal("Apply without an update did not fail")
	}
}

// The new binary keeps the old one's permissions (no execute bit added for
// group/others), and a binary that cannot be stat'ed is not replaced.
func TestApplyKeepsPermissionsAndNeedsTheOldBinary(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permissions")
	}
	src, p := applyPlan(t)
	dir, exe := oldExe(t, 0o700)
	if _, err := Apply(context.Background(), src, p, exe); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(exe); fi.Mode().Perm() != 0o700 {
		t.Fatalf("mode = %v, want 0700", fi.Mode())
	}
	missing := filepath.Join(dir, "gone")
	if _, err := Apply(context.Background(), src, p, missing); err == nil {
		t.Fatal("Apply created a binary that did not exist")
	}
	if _, err := os.Stat(missing); err == nil {
		t.Fatal("missing binary was created")
	}
	assertOnly(t, dir, "pqvolt")
}

func assertOnly(t *testing.T, dir string, names ...string) {
	t.Helper()
	assertOnlyOld(t, dir, false, names...)
}

// assertOnlyOld is assertOnly; with ignoreOld the `.old` files Windows leaves after renaming the running
// binary aside (the next update removes them) are not counted.
func assertOnlyOld(t *testing.T, dir string, ignoreOld bool, names ...string) {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range ents {
		if ignoreOld && strings.HasSuffix(e.Name(), ".old") {
			continue
		}
		got = append(got, e.Name())
	}
	if strings.Join(got, ",") != strings.Join(names, ",") {
		t.Fatalf("%s holds %v, want %v", dir, got, names)
	}
}

// Pick (the apps) replaces the CLI-binary choice; the rules stay the same.
func TestCheckPick(t *testing.T) {
	src := history(t)
	u := newUpdater(t, src, "1.0.25.1", 5, release.FamilyRelease, release.RC, release.VariantPlain)
	u.Pick = func(m *release.Manifest) (release.Asset, error) {
		if m.Release == "v1.0.25.3-rc1" {
			return release.Asset{}, errors.New("no app in rc1")
		}
		return m.CLIAsset("linux-amd64", release.VariantTPMStatic)
	}
	p, err := u.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if p.Release.Tag != "v1.0.25.2-p11" || p.Asset.Variant != release.VariantTPMStatic || len(p.Skipped) != 1 || !strings.Contains(p.Skipped[0], "no app in rc1") {
		t.Fatalf("plan = %+v", p)
	}
}

func TestDownloadVerified(t *testing.T) {
	src := history(t)
	p, err := newUpdater(t, src, "1.0.25.1", 5, release.FamilyRelease, release.Stable, release.VariantPlain).Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := DownloadVerified(context.Background(), src, p, MaxBinarySize, &buf); err != nil || buf.String() != "plain build 10" {
		t.Fatalf("%v %q", err, buf.String())
	}
	if err := DownloadVerified(context.Background(), src, p, p.Asset.Size-1, &buf); err == nil {
		t.Fatal("size above max accepted")
	}
	if err := DownloadVerified(context.Background(), src, &Plan{}, MaxBinarySize, &buf); err == nil {
		t.Fatal("empty plan accepted")
	}
}

// M3 (rc1 review): newest tag first, stop at the first verified candidate;
// an older release that does not verify is Skipped once a newer one
// verified (a rotated-out key), and the newest one still fails closed.
func TestCheckNewestFirstAndKeyRotation(t *testing.T) {
	ctx := context.Background()
	oldKey, newKey := testOtherKey, testReleaseKey // the binary trusts only newKey
	t.Run("up to date on the newest; an older release signed with the old key is skipped", func(t *testing.T) {
		src := &fakeSource{}
		src.addRelease(rel{tag: "v1.0.25.3-rc1", base: "1.0.25.3", n: 20, bins: bins(20), signer: oldKey})
		src.addRelease(rel{tag: "v1.0.25.3-rc2", base: "1.0.25.3", n: 25, bins: bins(25), signer: newKey})
		p, err := newUpdater(t, src, "1.0.25.3", 25, release.FamilyRelease, release.RC, release.VariantPlain).Check(ctx)
		if err != nil || p.UpdateAvailable() {
			t.Fatalf("%+v %v", p, err)
		}
		if len(p.Skipped) != 1 || !strings.HasPrefix(p.Skipped[0], "v1.0.25.3-rc1: ") || !strings.Contains(p.Skipped[0], "older than v1.0.25.3-rc2") {
			t.Fatalf("skipped = %q", p.Skipped)
		}
	})
	t.Run("the newest is the update; older releases are not even read", func(t *testing.T) {
		src := &fakeSource{}
		src.addRelease(rel{tag: "v1.0.25.3-rc2", base: "1.0.25.3", n: 25, bins: bins(25), signer: newKey})
		src.addRelease(rel{tag: "v1.0.25.3-rc1", base: "1.0.25.3", n: 20, bins: bins(20), signer: oldKey})
		src.addRelease(rel{tag: "v1.0.25.2", base: "1.0.25.2", n: 10, bins: bins(10), signer: oldKey})
		p, err := newUpdater(t, src, "1.0.25.2", 10, release.FamilyRelease, release.RC, release.VariantPlain).Check(ctx)
		if err != nil || p.Release.Tag != "v1.0.25.3-rc2" || len(p.Skipped) != 0 {
			t.Fatalf("%+v %v", p, err)
		}
		for _, u := range src.fetched {
			if !strings.Contains(u, "/v1.0.25.3-rc2/") {
				t.Fatalf("read %s", u)
			}
		}
	})
	t.Run("the newest does not verify: the whole check fails, whatever the listing order", func(t *testing.T) {
		src := &fakeSource{}
		src.addRelease(rel{tag: "v1.0.25.3-rc3", base: "1.0.25.3", n: 30, bins: bins(30), signer: oldKey})
		src.addRelease(rel{tag: "v1.0.25.3-rc2", base: "1.0.25.3", n: 25, bins: bins(25), signer: newKey})
		src.releases[0], src.releases[1] = src.releases[1], src.releases[0]
		_, err := newUpdater(t, src, "1.0.25.3", 20, release.FamilyRelease, release.RC, release.VariantPlain).Check(ctx)
		if !errors.Is(err, release.ErrBadReleaseSig) || !strings.Contains(err.Error(), "release v1.0.25.3-rc3") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("signature uploaded, release.json not yet: skipped, the older one is used", func(t *testing.T) {
		src := &fakeSource{}
		src.addRelease(rel{tag: "v1.0.25.3-rc1", base: "1.0.25.3", n: 20, bins: bins(20)})
		src.addRelease(rel{tag: "v1.0.25.3-rc2", base: "1.0.25.3", n: 25, bins: bins(25)})
		r := &src.releases[1]
		var kept []ReleaseAsset
		for _, a := range r.Assets {
			if a.Name != release.ManifestName {
				kept = append(kept, a)
			}
		}
		r.Assets = kept
		p, err := newUpdater(t, src, "1.0.25.3", 10, release.FamilyRelease, release.RC, release.VariantPlain).Check(ctx)
		if err != nil || p.Release.Tag != "v1.0.25.3-rc1" || len(p.Skipped) != 1 || !strings.Contains(p.Skipped[0], "v1.0.25.3-rc2: no release.json") {
			t.Fatalf("%+v %v", p, err)
		}
	})
}
