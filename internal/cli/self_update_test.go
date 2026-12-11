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
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/selfupdate"
)

// releaseServer serves a GitHub releases API and the release files, with one
// CLI binary (for this test's platform and variant) per release.
func releaseServer(t *testing.T, versions ...string) (*selfupdate.GitHub, map[string][]byte) {
	t.Helper()
	files := map[string][]byte{}
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	var rels []string
	for _, v := range versions {
		bin := []byte("binary " + v)
		sum := sha256.Sum256(bin)
		vv, err := selfupdate.ParseVersion(v)
		if err != nil {
			t.Fatal(err)
		}
		rj := fmt.Sprintf(`{"schema": 1, "version": %q, "channel": %q, "family": %q, "assets": [
		  {"name": "pqvolt-test", "kind": "cli", "platform": %q, "variant": %q, "sha256": %q}]}`,
			v, vv.Channel, vv.Family(), selfupdate.Platform(), selfupdate.BuildVariant(), hex.EncodeToString(sum[:]))
		base := srv.URL + "/pqvolt/pqvolt/releases/download/" + v + "/"
		files["/pqvolt/pqvolt/releases/download/"+v+"/pqvolt-test"] = bin
		files["/pqvolt/pqvolt/releases/download/"+v+"/release.json"] = []byte(rj)
		rels = append(rels, fmt.Sprintf(`{"tag_name": %q, "name": %q, "html_url": "https://github.com/pqvolt/pqvolt/releases/tag/%s",
		  "assets": [{"name": "release.json", "browser_download_url": %q}, {"name": "pqvolt-test", "browser_download_url": %q}]}`,
			v, v, v, base+"release.json", base+"pqvolt-test"))
	}
	mux.HandleFunc("/repos/pqvolt/pqvolt/releases", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("[" + strings.Join(rels, ",") + "]"))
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
		DownloadPrefix: srv.URL + "/pqvolt/pqvolt/releases/download/"}, files
}

func fakeExe(t *testing.T) string {
	t.Helper()
	exe := filepath.Join(t.TempDir(), "pqvolt")
	if err := os.WriteFile(exe, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	return exe
}

func TestSelfUpdateCheck(t *testing.T) {
	gh, _ := releaseServer(t, "v1.0.25.2-p11", "v1.0.25.3-rc1")
	exe := fakeExe(t)
	var out bytes.Buffer
	code, err := runSelfUpdate(context.Background(), &out, selfUpdateOptions{
		current: "v1.0.25.1-p11", check: true, source: gh, exe: exe,
	})
	if err != nil || code != selfUpdateExitAvailable {
		t.Fatalf("code %d, err %v; output:\n%s", code, err, out.String())
	}
	for _, want := range []string{"v1.0.25.1-p11", "channel stable", "Update available: v1.0.25.2-p11", "pqvolt-test", "sha256"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	if b, _ := os.ReadFile(exe); string(b) != "old" {
		t.Fatal("--check replaced the binary")
	}

	out.Reset()
	code, err = runSelfUpdate(context.Background(), &out, selfUpdateOptions{
		current: "v1.0.25.1-p11", channel: "rc", check: true, source: gh, exe: exe,
	})
	if err != nil || code != selfUpdateExitAvailable || !strings.Contains(out.String(), "Update available: v1.0.25.3-rc1") {
		t.Fatalf("--channel rc: code %d, err %v; output:\n%s", code, err, out.String())
	}

	out.Reset()
	code, err = runSelfUpdate(context.Background(), &out, selfUpdateOptions{
		current: "v1.0.25.2-p11", check: true, source: gh, exe: exe,
	})
	if err != nil || code != 0 || !strings.Contains(out.String(), "up to date") {
		t.Fatalf("up to date: code %d, err %v; output:\n%s", code, err, out.String())
	}
}

func TestSelfUpdateApply(t *testing.T) {
	gh, _ := releaseServer(t, "v1.0.25.2-p11")
	exe := fakeExe(t)
	var out bytes.Buffer
	code, err := runSelfUpdate(context.Background(), &out, selfUpdateOptions{
		current: "v1.0.25.1-p11", source: gh, exe: exe,
	})
	if err != nil || code != 0 {
		t.Fatalf("code %d, err %v; output:\n%s", code, err, out.String())
	}
	if b, _ := os.ReadFile(exe); string(b) != "binary v1.0.25.2-p11" {
		t.Fatalf("exe = %q", b)
	}
	if !strings.Contains(out.String(), "Updated pqvolt v1.0.25.1-p11 -> v1.0.25.2-p11") {
		t.Errorf("output:\n%s", out.String())
	}
}

func TestSelfUpdateRefusals(t *testing.T) {
	gh, _ := releaseServer(t, "v1.0.25.2-p11")
	for _, tt := range []struct {
		name string
		opts selfUpdateOptions
		want string
	}{
		{"local build", selfUpdateOptions{current: "dev"}, "local build"},
		{"cross family", selfUpdateOptions{current: "v1.0.25.1-p11", channel: "dev"}, "never crosses families"},
		{"unknown channel", selfUpdateOptions{current: "v1.0.25.1-p11", channel: "nightly"}, "unknown channel"},
	} {
		tt.opts.source, tt.opts.exe = gh, fakeExe(t)
		_, err := runSelfUpdate(context.Background(), &bytes.Buffer{}, tt.opts)
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: err = %v, want %q", tt.name, err, tt.want)
		}
	}
}

func TestSelfUpdateNotWritable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write anywhere")
	}
	gh, _ := releaseServer(t, "v1.0.25.2-p11")
	exe := fakeExe(t)
	dir := filepath.Dir(exe)
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
	_, err := runSelfUpdate(context.Background(), &bytes.Buffer{}, selfUpdateOptions{current: "v1.0.25.1-p11", source: gh, exe: exe})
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
