package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/selfupdate"
	"github.com/iluxav/nvolt/pkg/core/release"
	"github.com/iluxav/nvolt/pkg/core/sign"
)

// testRelease is one release for releaseServer: tag, base and build number
// (the commit is derived from the build number).
type testRelease struct {
	tag, base string
	n         int
}

func testCommit(n int) string { return fmt.Sprintf("%040x", n) }

// TEST-ONLY signing keys (fixed seeds).
var (
	suReleaseKey = suTestKey(0x11)
	suDevKey     = suTestKey(0x22)
)

func suTestKey(b byte) *sign.PrivateKey {
	k, err := sign.NewKeyFromSeed(bytes.Repeat([]byte{b}, sign.SeedSize))
	if err != nil {
		panic(err)
	}
	return k
}

// releaseServer serves a GitHub releases API and the release files, with one
// CLI binary (for this test's platform and variant) per release and
// release.json.sig (dev release: the test dev key, others: the test release
// key); the same build number gives the same bytes (build once, promote).
func releaseServer(t *testing.T, rels ...testRelease) *selfupdate.GitHub {
	t.Helper()
	files := map[string][]byte{}
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	var list []string
	for _, r := range rels {
		bin := []byte(fmt.Sprintf("binary build %d", r.n))
		sum := sha256.Sum256(bin)
		ch, _, _ := release.ParseTag(r.tag)
		rj := fmt.Sprintf(`{"schema": 2, "release": %q, "channel": %q, "base": %q, "build": %d, "commit": %q, "assets": [
		  {"name": "pqvolt-linux-amd64", "kind": "cli", "platform": "linux-amd64", "variant": "plain", "sha256": %q, "size": %d}]}`,
			r.tag, ch, r.base, r.n, testCommit(r.n), hex.EncodeToString(sum[:]), len(bin))
		base := srv.URL + "/pqvolt/pqvolt/releases/download/" + r.tag + "/"
		files["/pqvolt/pqvolt/releases/download/"+r.tag+"/pqvolt-linux-amd64"] = bin
		files["/pqvolt/pqvolt/releases/download/"+r.tag+"/release.json"] = []byte(rj)
		k := suReleaseKey
		if ch == release.Dev {
			k = suDevKey
		}
		sig, err := release.SignReleaseJSON(k, []byte(rj))
		if err != nil {
			t.Fatal(err)
		}
		files["/pqvolt/pqvolt/releases/download/"+r.tag+"/release.json.sig"] = sig
		list = append(list, fmt.Sprintf(`{"tag_name": %q, "name": %q, "html_url": "https://github.com/pqvolt/pqvolt/releases/tag/%s",
		  "assets": [{"name": "release.json", "browser_download_url": %q}, {"name": "release.json.sig", "browser_download_url": %q},
		  {"name": "pqvolt-linux-amd64", "browser_download_url": %q}]}`,
			r.tag, r.tag, r.tag, base+"release.json", base+"release.json.sig", base+"pqvolt-linux-amd64"))
	}
	mux.HandleFunc("/repos/pqvolt/pqvolt/releases", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("[" + strings.Join(list, ",") + "]"))
	})
	mux.HandleFunc("/pqvolt/pqvolt/releases/download/", func(w http.ResponseWriter, r *http.Request) {
		b, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	})
	return &selfupdate.GitHub{API: srv.URL, Repo: "pqvolt/pqvolt", Client: srv.Client(),
		DownloadPrefix: srv.URL + "/pqvolt/pqvolt/releases/download/"}
}

var testReleases = []testRelease{
	{"v1.0.25.2-p11", "1.0.25.2", 10},
	{"v1.0.25.3-rc1", "1.0.25.3", 20},
	{"dev", "1.0.25.3", 30},
}

func fakeExe(t *testing.T, name string) string {
	t.Helper()
	exe := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(exe, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	return exe
}

// opts: a build-5 binary of base 1.0.25.1 installed as name, its own home,
// trusting the test key of its family (as KeysFor would the real ones).
func suOpts(t *testing.T, gh *selfupdate.GitHub, name string) selfUpdateOptions {
	t.Helper()
	k := suReleaseKey
	if name == selfupdate.NameDev {
		k = suDevKey
	}
	return selfUpdateOptions{base: "v1.0.25.1", build: "5", commit: testCommit(5), source: gh,
		keys: []sign.PublicKey{k.Public()}, exe: fakeExe(t, name), home: t.TempDir(),
		platform: "linux-amd64", variant: release.VariantPlain}
}

func TestSelfUpdateCheckAndChannelSetting(t *testing.T) {
	gh := releaseServer(t, testReleases...)
	o := suOpts(t, gh, "pqvolt")
	o.check = true
	var out bytes.Buffer
	code, err := runSelfUpdate(context.Background(), &out, o)
	if err != nil || code != selfUpdateExitAvailable {
		t.Fatalf("code %d, err %v; output:\n%s", code, err, out.String())
	}
	for _, want := range []string{"v1.0.25.1 (build 5, g0000000)", "release family, channel stable",
		"Update available: v1.0.25.2 (build 10, g0000000), release v1.0.25.2-p11", "pqvolt-linux-amd64", "sha256"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	if b, _ := os.ReadFile(o.exe); string(b) != "old" {
		t.Fatal("--check replaced the binary")
	}

	// --channel rc is saved for this machine...
	out.Reset()
	o.channel = "rc"
	code, err = runSelfUpdate(context.Background(), &out, o)
	if err != nil || code != selfUpdateExitAvailable || !strings.Contains(out.String(), "Channel set to rc for this machine") ||
		!strings.Contains(out.String(), "release v1.0.25.3-rc1") {
		t.Fatalf("--channel rc: code %d, err %v; output:\n%s", code, err, out.String())
	}
	if b, err := os.ReadFile(filepath.Join(o.home, selfUpdateConfigFile)); err != nil || !strings.Contains(string(b), `"rc"`) {
		t.Fatalf("setting file: %q %v", b, err)
	}
	// ...and kept on the next run.
	out.Reset()
	o.channel = ""
	if _, err := runSelfUpdate(context.Background(), &out, o); err != nil || !strings.Contains(out.String(), "channel rc") ||
		!strings.Contains(out.String(), "release v1.0.25.3-rc1") {
		t.Fatalf("kept setting: %v\n%s", err, out.String())
	}
	// Back to stable.
	out.Reset()
	o.channel = "stable"
	if _, err := runSelfUpdate(context.Background(), &out, o); err != nil || !strings.Contains(out.String(), "release v1.0.25.2-p11") {
		t.Fatalf("back to stable: %v\n%s", err, out.String())
	}

	// The same build is up to date.
	out.Reset()
	o.base, o.build, o.commit, o.channel = "v1.0.25.2", "10", testCommit(10), ""
	code, err = runSelfUpdate(context.Background(), &out, o)
	if err != nil || code != 0 || !strings.Contains(out.String(), "up to date") {
		t.Fatalf("up to date: code %d, err %v; output:\n%s", code, err, out.String())
	}
}

// The family comes from the install name: pqvolt-dev follows dev only and
// takes no channel setting; the nvolt alias is the release family.
func TestSelfUpdateFamilyFromInstallName(t *testing.T) {
	gh := releaseServer(t, testReleases...)
	o := suOpts(t, gh, "pqvolt-dev")
	o.check = true
	var out bytes.Buffer
	if code, err := runSelfUpdate(context.Background(), &out, o); err != nil || code != selfUpdateExitAvailable ||
		!strings.Contains(out.String(), "dev family, channel dev") || !strings.Contains(out.String(), "release dev") {
		t.Fatalf("dev: %d %v\n%s", code, err, out.String())
	}
	o.channel = "rc"
	if _, err := runSelfUpdate(context.Background(), &bytes.Buffer{}, o); err == nil || !strings.Contains(err.Error(), "follows the dev builds") {
		t.Fatalf("--channel on pqvolt-dev: %v", err)
	}
	if _, err := os.Stat(filepath.Join(o.home, selfUpdateConfigFile)); err == nil {
		t.Fatal("setting saved for pqvolt-dev")
	}

	o = suOpts(t, gh, "nvolt")
	o.check = true
	out.Reset()
	if _, err := runSelfUpdate(context.Background(), &out, o); err != nil || !strings.Contains(out.String(), "release v1.0.25.2-p11") {
		t.Fatalf("nvolt: %v\n%s", err, out.String())
	}
}

func TestSelfUpdateApply(t *testing.T) {
	gh := releaseServer(t, testReleases...)
	o := suOpts(t, gh, "pqvolt")
	var out bytes.Buffer
	code, err := runSelfUpdate(context.Background(), &out, o)
	if err != nil || code != 0 {
		t.Fatalf("code %d, err %v; output:\n%s", code, err, out.String())
	}
	if b, _ := os.ReadFile(o.exe); string(b) != "binary build 10" {
		t.Fatalf("exe = %q", b)
	}
	if !strings.Contains(out.String(), "Updated pqvolt v1.0.25.1 (build 5, g0000000) -> v1.0.25.2 (build 10, g0000000)") ||
		!strings.Contains(out.String(), "signature and sha256 checked") {
		t.Errorf("output:\n%s", out.String())
	}
}

func TestSelfUpdateRefusals(t *testing.T) {
	gh := releaseServer(t, testReleases...)
	for _, tt := range []struct {
		name string
		edit func(o *selfUpdateOptions)
		want string
	}{
		{"local build", func(o *selfUpdateOptions) { o.base, o.build, o.commit = "dev", "", "" }, "local build"},
		{"stamped base without build", func(o *selfUpdateOptions) { o.build = "" }, "local build"},
		{"unknown channel", func(o *selfUpdateOptions) { o.channel = "nightly" }, "unknown channel"},
		{"dev is not a setting", func(o *selfUpdateOptions) { o.channel = "dev" }, "unknown channel"},
		{"unknown install name", func(o *selfUpdateOptions) { o.exe = fakeExe(t, "pqvolt-linux-amd64") }, "installed as"},
		{"release signed by an untrusted key", func(o *selfUpdateOptions) { o.keys = []sign.PublicKey{suTestKey(0x33).Public()} }, "does not trust"},
		{"pqvolt trusting only the dev key", func(o *selfUpdateOptions) { o.keys = []sign.PublicKey{suDevKey.Public()} }, "does not trust"},
	} {
		o := suOpts(t, gh, "pqvolt")
		tt.edit(&o)
		_, err := runSelfUpdate(context.Background(), &bytes.Buffer{}, o)
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: err = %v, want %q", tt.name, err, tt.want)
		}
		if b, _ := os.ReadFile(o.exe); string(b) != "old" {
			t.Errorf("%s: binary replaced", tt.name)
		}
	}
	// A broken setting file is an error, not a silent stable.
	o := suOpts(t, gh, "pqvolt")
	if err := os.WriteFile(filepath.Join(o.home, selfUpdateConfigFile), []byte(`{"channel":"beta"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runSelfUpdate(context.Background(), &bytes.Buffer{}, o); err == nil || !strings.Contains(err.Error(), "beta") {
		t.Fatalf("broken setting: %v", err)
	}
}

func TestSelfUpdateNotWritable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write anywhere")
	}
	if runtime.GOOS == "windows" {
		t.Skip("directory permission bits do not stop writes on Windows")
	}
	gh := releaseServer(t, testReleases...)
	o := suOpts(t, gh, "pqvolt")
	dir := filepath.Dir(o.exe)
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
	_, err := runSelfUpdate(context.Background(), &bytes.Buffer{}, o)
	if !errors.Is(err, selfupdate.ErrNotWritable) || !strings.Contains(err.Error(), "sudo") {
		t.Fatalf("err = %v", err)
	}
}

func TestSelfUpdateRegistered(t *testing.T) {
	c, _, err := rootCmd.Find([]string{"self-update"})
	if err != nil || c.Name() != "self-update" {
		t.Fatalf("self-update not registered: %v", err)
	}
	for _, f := range []string{"check", "channel"} {
		if c.Flags().Lookup(f) == nil {
			t.Errorf("self-update has no --%s", f)
		}
	}
}

func TestDisplayVersion(t *testing.T) {
	c := "a6e3fe5892ec631096c3614044d92bdb8ddd169c"
	for _, tc := range [][4]string{
		{"v1.0.25.3", "1234", c, "v1.0.25.3 (build 1234, ga6e3fe5)"},
		{"dev", "", "", "dev"},
		{"v1.0.25.3", "", "", "v1.0.25.3"},
	} {
		if got := displayVersion(tc[0], tc[1], tc[2]); got != tc[3] {
			t.Errorf("displayVersion%q = %q", tc[:3], got)
		}
	}
}

// L7 (rc1 review): as root (sudo) a note says root's channel setting is used;
// not for pqvolt-dev (no channel setting) and not for other users.
func TestSelfUpdateRootChannelNote(t *testing.T) {
	old := selfUpdateAsRoot
	t.Cleanup(func() { selfUpdateAsRoot = old })
	gh := releaseServer(t, testReleases...)
	for _, tc := range []struct {
		name string
		root bool
		want bool
	}{{"pqvolt", true, true}, {"pqvolt", false, false}, {selfupdate.NameDev, true, false}} {
		selfUpdateAsRoot = func() bool { return tc.root }
		o := suOpts(t, gh, tc.name)
		o.check = true
		var out bytes.Buffer
		if _, err := runSelfUpdate(context.Background(), &out, o); err != nil {
			t.Fatal(err)
		}
		got := strings.Contains(out.String(), "Note: running as root, so root's channel setting is used ("+filepath.Join(o.home, "self-update.json")+": stable)")
		if got != tc.want {
			t.Errorf("%s root=%v: note shown %v, want %v:\n%s", tc.name, tc.root, got, tc.want, out.String())
		}
	}
}

// U16: on macOS self-update also replaces pqvolt-se next to pqvolt (the
// release's helper, verified the same way) and says so. Runs on a Mac only
// (Apply follows the running OS); internal/selfupdate tests every OS's rules.
func TestSelfUpdateMacAlsoUpdatesSEHelper(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS rule")
	}
	bin, helper := []byte("binary build 10"), []byte("helper build 10")
	sb, sh := sha256.Sum256(bin), sha256.Sum256(helper)
	rj := []byte(fmt.Sprintf(`{"schema": 2, "release": "v1.0.25.2-p11", "channel": "stable", "base": "1.0.25.2", "build": 10, "commit": %q, "assets": [
	  {"name": "pqvolt-darwin-arm64", "kind": "cli", "platform": "darwin-arm64", "variant": "plain", "sha256": %q, "size": %d},
	  {"name": "pqvolt-se-darwin-arm64", "kind": "helper", "platform": "darwin-arm64", "variant": "se", "sha256": %q, "size": %d}]}`,
		testCommit(10), hex.EncodeToString(sb[:]), len(bin), hex.EncodeToString(sh[:]), len(helper)))
	sig, err := release.SignReleaseJSON(suReleaseKey, rj)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	dl := srv.URL + "/pqvolt/pqvolt/releases/download/v1.0.25.2-p11/"
	files := map[string][]byte{"release.json": rj, "release.json.sig": sig, "pqvolt-darwin-arm64": bin, "pqvolt-se-darwin-arm64": helper}
	var assets []string
	for n := range files {
		assets = append(assets, fmt.Sprintf(`{"name": %q, "browser_download_url": %q}`, n, dl+n))
	}
	mux.HandleFunc("/repos/pqvolt/pqvolt/releases", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, `[{"tag_name": "v1.0.25.2-p11", "name": "v1.0.25.2-p11", "assets": [%s]}]`, strings.Join(assets, ","))
	})
	mux.HandleFunc("/pqvolt/pqvolt/releases/download/v1.0.25.2-p11/", func(w http.ResponseWriter, r *http.Request) {
		b, ok := files[filepath.Base(r.URL.Path)]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	})
	gh := &selfupdate.GitHub{API: srv.URL, Repo: "pqvolt/pqvolt", Client: srv.Client(), DownloadPrefix: srv.URL + "/pqvolt/pqvolt/releases/download/"}
	o := suOpts(t, gh, "pqvolt")
	o.platform = "darwin-arm64"
	se := filepath.Join(filepath.Dir(o.exe), "pqvolt-se")
	if err := os.WriteFile(se, []byte("old helper"), 0o755); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if code, err := runSelfUpdate(context.Background(), &out, o); err != nil || code != 0 {
		t.Fatalf("code %d, err %v\n%s", code, err, out.String())
	}
	if b, _ := os.ReadFile(se); string(b) != "helper build 10" {
		t.Fatalf("pqvolt-se = %q", b)
	}
	if b, _ := os.ReadFile(o.exe); string(b) != "binary build 10" {
		t.Fatalf("pqvolt = %q", b)
	}
	if !strings.Contains(out.String(), "Also updated "+se) {
		t.Errorf("output:\n%s", out.String())
	}
}
