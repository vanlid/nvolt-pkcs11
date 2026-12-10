package main

import (
	"archive/zip"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/mobile"
)

// The fixture is what the Swift test expects: the laptop unlocks demo/default
// from fixture.json alone (raw scalar + framed "fake" blob) and reveals the
// expected value through pkg/mobile.
func TestFixtureUnlocksAsLaptop(t *testing.T) {
	skipOnWindows(t)
	out := filepath.Join(t.TempDir(), "fixture")
	if err := run(out); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(out, "fixture.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fx Fixture
	if err := json.Unmarshal(b, &fx); err != nil {
		t.Fatal(err)
	}
	if !fx.TestOnly || fx.SealerName != "fake" {
		t.Fatalf("fixture header: %+v", fx)
	}
	scalar, _ := base64.StdEncoding.DecodeString(fx.LaptopP256Scalar)
	priv, err := ecdh.P256().NewPrivateKey(scalar)
	if err != nil {
		t.Fatal(err)
	}
	blob, _ := base64.StdEncoding.DecodeString(fx.LaptopSealedBlob)

	c := mobile.NewClient(t.TempDir(), "")
	id, err := c.AddRepo(fx.RepoURL)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Unlock(id, fx.Project, fx.Environment, fx.LaptopMachineID, p256{priv}, fakeSealer{}, blob); err != nil {
		t.Fatal(err)
	}
	got, err := c.Reveal(id, fx.Project, fx.Environment, fx.Key)
	if err != nil {
		t.Fatal(err)
	}
	if got != fx.Expected {
		t.Fatalf("reveal = %q, want %q", got, fx.Expected)
	}

	// The seeded app data (what the device tests open, since the apps'
	// AddRepo refuses file://) has the repo under repo_id and reveals too.
	if fx.RepoID != "owner_vault" || fx.AppData != appDataDir {
		t.Fatalf("repo_id %q app_data %q", fx.RepoID, fx.AppData)
	}
	seeded := mobile.NewClient(filepath.Join(out, fx.AppData), "")
	if err := seeded.Unlock(fx.RepoID, fx.Project, fx.Environment, fx.LaptopMachineID, p256{priv}, fakeSealer{}, blob); err != nil {
		t.Fatal(err)
	}
	if got, err := seeded.Reveal(fx.RepoID, fx.Project, fx.Environment, fx.Key); err != nil || got != fx.Expected {
		t.Fatalf("seeded reveal = %q, %v", got, err)
	}
	if err := seeded.Sync(fx.RepoID); err != nil {
		t.Fatalf("seeded clone cannot sync with the fixture remote: %v", err)
	}
}

// The rewrite app data's clone refuses its first Sync (history rewritten);
// RewriteStatus lists exactly the fixture's dropped commit, and after
// AcceptRewrite the laptop still reveals the secret.
func TestRewriteFixtureRefusesThenAccepts(t *testing.T) {
	skipOnWindows(t)
	out := filepath.Join(t.TempDir(), "fixture")
	if err := run(out); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(out, "fixture.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fx Fixture
	if err := json.Unmarshal(b, &fx); err != nil {
		t.Fatal(err)
	}
	if fx.RewriteRepoID != "owner_rewrite" || fx.RewriteAppData != rewriteAppDataDir || fx.RewriteBranch == "" {
		t.Fatalf("rewrite fields: %+v", fx)
	}
	c := mobile.NewClient(filepath.Join(out, fx.RewriteAppData), "")
	if err := c.Sync(fx.RewriteRepoID); err == nil || !strings.HasPrefix(err.Error(), "history rewritten") {
		t.Fatalf("sync = %v, want history rewritten", err)
	}
	js, err := c.RewriteStatus(fx.RewriteRepoID)
	if err != nil {
		t.Fatal(err)
	}
	var st struct {
		Rewritten bool     `json:"rewritten"`
		Branch    string   `json:"branch"`
		Remote    string   `json:"remote"`
		Dropped   []string `json:"dropped"`
	}
	if err := json.Unmarshal([]byte(js), &st); err != nil {
		t.Fatal(err)
	}
	if !st.Rewritten || st.Branch != fx.RewriteBranch || len(st.Dropped) != 1 || st.Dropped[0] != fx.RewriteDropped {
		t.Fatalf("status %s, fixture dropped %q", js, fx.RewriteDropped)
	}
	if err := c.AcceptRewrite(fx.RewriteRepoID, st.Remote); err != nil {
		t.Fatal(err)
	}
	if err := c.Sync(fx.RewriteRepoID); err != nil {
		t.Fatalf("sync after accept: %v", err)
	}
	scalar, _ := base64.StdEncoding.DecodeString(fx.LaptopP256Scalar)
	priv, err := ecdh.P256().NewPrivateKey(scalar)
	if err != nil {
		t.Fatal(err)
	}
	blob, _ := base64.StdEncoding.DecodeString(fx.LaptopSealedBlob)
	if err := c.Unlock(fx.RewriteRepoID, fx.Project, fx.Environment, fx.LaptopMachineID, p256{priv}, fakeSealer{}, blob); err != nil {
		t.Fatal(err)
	}
	if got, err := c.Reveal(fx.RewriteRepoID, fx.Project, fx.Environment, fx.Key); err != nil || got != fx.Expected {
		t.Fatalf("reveal after accept = %q, %v", got, err)
	}
}

// -zip keeps the seeded clone's .git (Gradle's Zip task would drop it).
func TestZipKeepsGitDirs(t *testing.T) {
	skipOnWindows(t)
	out := filepath.Join(t.TempDir(), "fixture")
	if err := runFor(out, false); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "fixture.zip")
	if err := zipDir(out, dst); err != nil {
		t.Fatal(err)
	}
	zr, err := zip.OpenReader(dst)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	want := map[string]bool{"fixture.json": false, "appdata/repos.json": false, "appdata/repos/owner_vault/.git/config": false, "owner/vault.git/HEAD": false,
		"appdata-rewrite/repos/owner_rewrite/.git/config": false, "owner/rewrite.git/HEAD": false}
	for _, f := range zr.File {
		if _, ok := want[f.Name]; ok {
			want[f.Name] = true
		}
	}
	for n, ok := range want {
		if !ok {
			t.Errorf("zip lacks %s", n)
		}
	}
}

func TestRefusesSSDVolume(t *testing.T) {
	if err := run("/Volumes/x/fixture"); err == nil {
		t.Fatal("want refusal for /Volumes paths")
	}
}

// -target android writes the same fixture (no /Volumes check: it is zipped
// into the test APK), with the laptop's SPKI DER matching its scalar.
func TestAndroidTargetPublicDER(t *testing.T) {
	skipOnWindows(t)
	out := filepath.Join(t.TempDir(), "fixture")
	if err := runFor(out, false); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(out, "fixture.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fx Fixture
	if err := json.Unmarshal(b, &fx); err != nil {
		t.Fatal(err)
	}
	scalar, _ := base64.StdEncoding.DecodeString(fx.LaptopP256Scalar)
	priv, err := ecdh.P256().NewPrivateKey(scalar)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := base64.StdEncoding.DecodeString(fx.LaptopPublicDER)
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		t.Fatal(err)
	}
	k, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("public key type %T", pub)
	}
	ek, err := k.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	if !ek.Equal(priv.PublicKey()) {
		t.Fatal("public DER does not match the scalar")
	}
}

type p256 struct{ k *ecdh.PrivateKey }

func (p256) KeyType() string { return "p256" }
func (p p256) PublicDER() ([]byte, error) {
	return nil, nil // not needed by Unlock
}
func (p p256) Recover(ct []byte) ([]byte, error) { return hybrid.NewSoftwareP256Key(p.k).Recover(ct) }

// A mistyped -out must never wipe an unrelated directory; a previous fixture
// (or an empty dir) is replaced.
func TestRefusesToClearForeignDir(t *testing.T) {
	skipOnWindows(t)
	dir := t.TempDir()
	keep := filepath.Join(dir, "important.txt")
	if err := os.WriteFile(keep, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(dir); err == nil {
		t.Fatal("run cleared a directory without fixture.json")
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatalf("foreign file was removed: %v", err)
	}
	out := filepath.Join(t.TempDir(), "fixture")
	if err := run(out); err != nil {
		t.Fatal(err)
	}
	if err := run(out); err != nil {
		t.Fatalf("re-running over a fixture: %v", err)
	}
}

// skipOnWindows: the fixture's vault remote is a file:// URL, which go-git
// cannot serve on Windows (see pkg/mobile/fileurl_test.go); the fixture is
// only built on macOS/Linux for the iOS and Android app tests.
func skipOnWindows(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("file:// remotes are not supported by go-git on Windows (fixture is for the iOS/Android tests)")
	}
}
