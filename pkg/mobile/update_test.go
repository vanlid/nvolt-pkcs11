package mobile

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/iluxav/nvolt/internal/selfupdate"
	"github.com/iluxav/nvolt/pkg/core/release"
	"github.com/iluxav/nvolt/pkg/core/sign"
)

// TEST-ONLY signing keys (fixed seeds; never trusted by a real build).
var (
	updReleaseKey = updTestKey(0x11)
	updDevKey     = updTestKey(0x22)
	updOtherKey   = updTestKey(0x33)
)

func updTestKey(b byte) *sign.PrivateKey {
	k, err := sign.NewKeyFromSeed(bytes.Repeat([]byte{b}, sign.SeedSize))
	if err != nil {
		panic(err)
	}
	return k
}

// fakeRelease is one release the fake GitHub serves.
type fakeRelease struct {
	tag, base string
	n         int
	files     map[string][]byte // name -> bytes (the app files)
	signer    *sign.PrivateKey  // nil: dev key for dev, else release key
	// edit changes release.json AFTER it was signed (tampering), or the
	// listed assets before (lying about a file).
	tamper     func([]byte) []byte
	editAssets func([]release.Asset) []release.Asset
	noSig      bool
}

type fakeGitHub struct {
	srv   *httptest.Server
	mu    sync.Mutex
	paths []string
	rels  []fakeRelease
	blobs map[string][]byte // URL path -> bytes
}

func apk(n int) []byte { return []byte(fmt.Sprintf("signed apk of build %d", n)) }
func ipa(n int) []byte { return []byte(fmt.Sprintf("ipa of build %d", n)) }

func appFiles(n int) map[string][]byte {
	return map[string][]byte{
		"pqvolt-android.apk":          apk(n),
		"pqvolt-android-unsigned.apk": []byte(fmt.Sprintf("unsigned apk %d", n)),
		"pqvolt-ios.ipa":              ipa(n),
	}
}

func newFakeGitHub(t *testing.T, rels ...fakeRelease) *fakeGitHub {
	t.Helper()
	f := &fakeGitHub{rels: rels, blobs: map[string][]byte{}}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	type ghAsset struct {
		Name string `json:"name"`
		URL  string `json:"browser_download_url"`
		Size int64  `json:"size"`
	}
	type ghRel struct {
		Tag     string    `json:"tag_name"`
		HTMLURL string    `json:"html_url"`
		Assets  []ghAsset `json:"assets"`
	}
	var list []ghRel
	for _, r := range rels {
		ch, _, ok := release.ParseTag(r.tag)
		if !ok {
			t.Fatalf("bad tag %s", r.tag)
		}
		gr := ghRel{Tag: r.tag, HTMLURL: "https://github.com/pqvolt/pqvolt/releases/tag/" + r.tag}
		var assets []release.Asset
		add := func(name string, b []byte) {
			p := "/pqvolt/pqvolt/releases/download/" + r.tag + "/" + name
			f.blobs[p] = b
			gr.Assets = append(gr.Assets, ghAsset{Name: name, URL: f.srv.URL + p, Size: int64(len(b))})
		}
		for name, b := range r.files {
			add(name, b)
			sum := sha256.Sum256(b)
			kind, platform, variant := release.ClassifyAsset(name)
			assets = append(assets, release.Asset{Name: name, Kind: kind, Platform: platform, Variant: variant, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(b))})
		}
		sort.Slice(assets, func(i, j int) bool { return assets[i].Name < assets[j].Name })
		if r.editAssets != nil {
			assets = r.editAssets(assets)
		}
		b, err := release.ParseBuild(r.base, fmt.Sprint(r.n), fmt.Sprintf("%040x", r.n))
		if err != nil {
			t.Fatal(err)
		}
		mj := (&release.Manifest{Release: r.tag, Channel: ch, Build: b, Assets: assets}).Marshal()
		k := r.signer
		if k == nil {
			k = updReleaseKey
			if ch == release.Dev {
				k = updDevKey
			}
		}
		sig, err := release.SignReleaseJSON(k, mj)
		if err != nil {
			t.Fatal(err)
		}
		if r.tamper != nil {
			mj = r.tamper(mj)
		}
		add(release.ManifestName, mj)
		if !r.noSig {
			add(release.SigName, sig)
		}
		list = append(list, gr)
	}
	body, _ := json.Marshal(list)
	f.blobs["/repos/pqvolt/pqvolt/releases"] = body

	oldSrc, oldKeys := newUpdateSource, updateKeys
	t.Cleanup(func() { newUpdateSource, updateKeys = oldSrc, oldKeys })
	newUpdateSource = func() selfupdate.Source {
		return &selfupdate.GitHub{API: f.srv.URL, Repo: "pqvolt/pqvolt", Client: f.srv.Client(),
			DownloadPrefix: f.srv.URL + "/pqvolt/pqvolt/releases/download/"}
	}
	updateKeys = func(fam release.Family) ([]sign.PublicKey, error) {
		if fam == release.FamilyDev {
			return []sign.PublicKey{updDevKey.Public()}, nil
		}
		return []sign.PublicKey{updReleaseKey.Public()}, nil
	}
	return f
}

func (f *fakeGitHub) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.paths = append(f.paths, r.URL.Path)
	f.mu.Unlock()
	b, ok := f.blobs[r.URL.Path]
	if !ok {
		http.NotFound(w, r)
		return
	}
	_, _ = w.Write(b)
}

func commitHex(n int) string { return fmt.Sprintf("%040x", n) }

func checkJSON(t *testing.T, platform, family, channel string, n int) map[string]any {
	t.Helper()
	out, err := CheckUpdate(platform, family, channel, "1.0.25.3", fmt.Sprint(n), commitHex(n))
	if err != nil {
		t.Fatalf("CheckUpdate: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// A stable and an rc above the app's build 5, and a dev release.
func history(t *testing.T, edit func(*fakeRelease)) *fakeGitHub {
	rels := []fakeRelease{
		{tag: "v1.0.25.3-rc1", base: "1.0.25.3", n: 10, files: appFiles(10)},
		{tag: "v1.0.25.3-rc2", base: "1.0.25.3", n: 20, files: appFiles(20)},
		{tag: "dev", base: "1.0.25.3", n: 30, files: appFiles(30)},
	}
	if edit != nil {
		for i := range rels {
			edit(&rels[i])
		}
	}
	return newFakeGitHub(t, rels...)
}

func TestCheckUpdateGoodAndroidAndDownload(t *testing.T) {
	f := history(t, nil)
	m := checkJSON(t, UpdatePlatformAndroid, "release", "rc", 5)
	if m["available"] != true || m["release"] != "v1.0.25.3-rc2" || m["asset"] != "pqvolt-android.apk" {
		t.Fatalf("check = %v", m)
	}
	sum := sha256.Sum256(apk(20))
	if m["sha256"] != hex.EncodeToString(sum[:]) || m["size"] != float64(len(apk(20))) || m["current"] != "v1.0.25.3 (build 5, g0000000)" {
		t.Fatalf("check = %v", m)
	}
	if !strings.HasPrefix(m["url"].(string), f.srv.URL+"/pqvolt/pqvolt/releases/download/v1.0.25.3-rc2/") {
		t.Fatalf("url %v", m["url"])
	}

	cache := t.TempDir()
	stale := filepath.Join(cache, updateDirName, "old.apk")
	_ = os.MkdirAll(filepath.Dir(stale), 0o700)
	_ = os.WriteFile(stale, []byte("old"), 0o600)
	p, err := DownloadUpdate("release", "rc", "1.0.25.3", "5", commitHex(5), m["sha256"].(string), cache)
	if err != nil {
		t.Fatal(err)
	}
	if p != filepath.Join(cache, updateDirName, "pqvolt-android.apk") {
		t.Fatalf("path %s", p)
	}
	got, _ := os.ReadFile(p)
	if !bytes.Equal(got, apk(20)) {
		t.Fatalf("downloaded %q", got)
	}
	ents, _ := os.ReadDir(filepath.Dir(p))
	if len(ents) != 1 {
		t.Fatalf("left in the update dir: %v", ents)
	}
	// Only the releases API and release downloads were requested.
	for _, path := range f.paths {
		if path != "/repos/pqvolt/pqvolt/releases" && !strings.HasPrefix(path, "/pqvolt/pqvolt/releases/download/") {
			t.Fatalf("requested %s", path)
		}
	}
}

func TestCheckUpdateStableIgnoresRC(t *testing.T) {
	history(t, nil)
	m := checkJSON(t, UpdatePlatformAndroid, "release", "stable", 5)
	if m["available"] != false || m["channel"] != "stable" {
		t.Fatalf("check = %v", m)
	}
}

func TestCheckUpdateIOSPicksTheIPA(t *testing.T) {
	history(t, nil)
	m := checkJSON(t, UpdatePlatformIOS, "release", "rc", 5)
	sum := sha256.Sum256(ipa(20))
	if m["available"] != true || m["asset"] != "pqvolt-ios.ipa" || m["sha256"] != hex.EncodeToString(sum[:]) {
		t.Fatalf("check = %v", m)
	}
}

func TestCheckUpdateFamilies(t *testing.T) {
	history(t, nil)
	// The dev app follows dev only (the channel setting is ignored).
	m := checkJSON(t, UpdatePlatformAndroid, "dev", "stable", 5)
	if m["available"] != true || m["release"] != "dev" || m["channel"] != "dev" {
		t.Fatalf("dev check = %v", m)
	}
	// A release app never takes the dev release, even with the higher build.
	m = checkJSON(t, UpdatePlatformAndroid, "release", "rc", 25)
	if m["available"] != false {
		t.Fatalf("release app took %v", m)
	}
}

func TestCheckUpdateNeverDowngrades(t *testing.T) {
	history(t, nil)
	for _, n := range []int{20, 21, 99} {
		if m := checkJSON(t, UpdatePlatformAndroid, "release", "rc", n); m["available"] != false {
			t.Fatalf("build %d: %v", n, m)
		}
	}
}

func TestCheckUpdateRefusesTamperedReleaseJSON(t *testing.T) {
	history(t, func(r *fakeRelease) {
		if r.tag == "v1.0.25.3-rc2" {
			r.tamper = func(b []byte) []byte { return bytes.Replace(b, []byte(`"build": 20`), []byte(`"build": 21`), 1) }
		}
	})
	_, err := CheckUpdate(UpdatePlatformAndroid, "release", "rc", "1.0.25.3", "5", commitHex(5))
	if err == nil || !strings.Contains(err.Error(), "v1.0.25.3-rc2") {
		t.Fatalf("err = %v (no fall back to rc1)", err)
	}
}

func TestCheckUpdateRefusesWrongKeyAndMissingSig(t *testing.T) {
	for name, edit := range map[string]func(*fakeRelease){
		"other key": func(r *fakeRelease) { r.signer = updOtherKey },
		"dev key":   func(r *fakeRelease) { r.signer = updDevKey },
		"no sig":    func(r *fakeRelease) { r.noSig = true },
	} {
		t.Run(name, func(t *testing.T) {
			history(t, func(r *fakeRelease) {
				if r.tag == "v1.0.25.3-rc2" {
					edit(r)
				}
			})
			if _, err := CheckUpdate(UpdatePlatformAndroid, "release", "rc", "1.0.25.3", "5", commitHex(5)); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestDownloadUpdateRefusesWrongSHAAndSize(t *testing.T) {
	for name, edit := range map[string]func([]release.Asset) []release.Asset{
		"wrong sha": func(as []release.Asset) []release.Asset {
			for i := range as {
				if as[i].Name == "pqvolt-android.apk" {
					sum := sha256.Sum256([]byte("evil"))
					as[i].SHA256 = hex.EncodeToString(sum[:])
				}
			}
			return as
		},
		"bigger size": func(as []release.Asset) []release.Asset {
			for i := range as {
				if as[i].Name == "pqvolt-android.apk" {
					as[i].Size += 5
				}
			}
			return as
		},
		"smaller size": func(as []release.Asset) []release.Asset {
			for i := range as {
				if as[i].Name == "pqvolt-android.apk" {
					as[i].Size -= 5
				}
			}
			return as
		},
	} {
		t.Run(name, func(t *testing.T) {
			history(t, func(r *fakeRelease) {
				if r.tag == "v1.0.25.3-rc2" {
					r.editAssets = edit
				}
			})
			m := checkJSON(t, UpdatePlatformAndroid, "release", "rc", 5)
			cache := t.TempDir()
			p, err := DownloadUpdate("release", "rc", "1.0.25.3", "5", commitHex(5), m["sha256"].(string), cache)
			if err == nil {
				t.Fatalf("downloaded %s", p)
			}
			ents, _ := os.ReadDir(filepath.Join(cache, updateDirName))
			if len(ents) != 0 {
				t.Fatalf("left behind: %v", ents)
			}
		})
	}
}

func TestDownloadUpdateRefusesAnotherUpdate(t *testing.T) {
	history(t, nil)
	sum := sha256.Sum256(apk(10)) // rc1's APK, but rc2 is the update now
	_, err := DownloadUpdate("release", "rc", "1.0.25.3", "5", commitHex(5), hex.EncodeToString(sum[:]), t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "changed since the check") {
		t.Fatalf("err = %v", err)
	}
	if _, err := DownloadUpdate("release", "rc", "1.0.25.3", "5", commitHex(5), "", t.TempDir()); err == nil {
		t.Fatal("no expected sha accepted")
	}
	if _, err := DownloadUpdate("release", "rc", "1.0.25.3", "5", commitHex(5), hex.EncodeToString(sum[:]), "relative/dir"); err == nil {
		t.Fatal("relative cache dir accepted")
	}
}

func TestCheckUpdateRefusesBadIdentity(t *testing.T) {
	history(t, nil)
	for name, args := range map[string][6]string{
		"unstamped build": {"android", "release", "stable", "1.0.25.3", "0", ""},
		"no commit":       {"android", "release", "stable", "1.0.25.3", "5", ""},
		"bad channel":     {"android", "release", "beta", "1.0.25.3", "5", commitHex(5)},
		"bad family":      {"android", "nightly", "stable", "1.0.25.3", "5", commitHex(5)},
		"bad platform":    {"windows", "release", "stable", "1.0.25.3", "5", commitHex(5)},
		"bad base":        {"android", "release", "stable", "dev", "5", commitHex(5)},
	} {
		if _, err := CheckUpdate(args[0], args[1], args[2], args[3], args[4], args[5]); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	_, err := CheckUpdate("android", "release", "stable", "1.0.25.3", "0", "")
	if err != errNotStamped {
		t.Fatalf("unstamped: %v", err)
	}
}

// The real key slots are filled: a release-family app checks with the
// compiled-in release key (no network here: the source has no releases).
func TestCheckUpdateUsesCompiledInKeys(t *testing.T) {
	f := newFakeGitHub(t)
	updateKeys = release.KeysFor
	m := checkJSON(t, UpdatePlatformAndroid, "release", "stable", 5)
	if m["available"] != false || len(f.paths) != 1 {
		t.Fatalf("check = %v paths %v", m, f.paths)
	}
}
