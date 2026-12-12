package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/selfupdate"
	"github.com/iluxav/nvolt/pkg/core/release"
	"github.com/iluxav/nvolt/pkg/core/sign"
)

// TestSelfUpdateReplacesARealBinary (opt-in: PQVOLT_TEST_REAL_SWAP=1; builds
// pqvolt twice, ~1 min): a real pqvolt binary of build 5, installed as
// pqvolt and as pqvolt-dev in temp dirs, is replaced by a real build 6 served
// from a local fake release server (httptest; release.json signed with a
// TEST key), while the old binary is still running. The new file must run
// and print the new version; the running old process must finish normally.
// On macOS (with swiftc) a real pqvolt-se next to it is replaced too (U16)
// and runs afterwards.
// Never touches a real install or ~/.nvolt (own home, temp dirs).
func TestSelfUpdateReplacesARealBinary(t *testing.T) {
	if os.Getenv("PQVOLT_TEST_REAL_SWAP") == "" {
		t.Skip("set PQVOLT_TEST_REAL_SWAP=1 (builds real binaries)")
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	build := func(n int, out string) {
		t.Helper()
		p := "github.com/iluxav/nvolt/internal/cli"
		ld := fmt.Sprintf("-s -w -X %s.version=v1.0.25.3 -X %s.buildNumber=%d -X %s.buildCommit=%040x", p, p, n, p, n)
		cmd := exec.Command("go", "build", "-trimpath", "-tags", "nethttpomithttp2", "-ldflags", ld, "-o", out, "./cmd/pqvolt")
		cmd.Dir = root
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("go build: %v\n%s", err, b)
		}
	}
	bins := t.TempDir()
	oldBin, newBin := filepath.Join(bins, "old"), filepath.Join(bins, "new")
	build(5, oldBin)
	build(6, newBin)
	newBytes, err := os.ReadFile(newBin)
	if err != nil {
		t.Fatal(err)
	}
	// The release's platform name: linux-amd64 (any host; the name release.json
	// allows, the bytes are this host's build), or this Mac's with its helper.
	platform, cliName := "linux-amd64", "pqvolt-linux-amd64"
	var helperBytes []byte
	if runtime.GOOS == "darwin" {
		if _, err := exec.LookPath("swiftc"); err == nil {
			platform = "darwin-" + runtime.GOARCH
			cliName = "pqvolt-" + platform
			hb := filepath.Join(bins, "pqvolt-se")
			cmd := exec.Command("swiftc", "-swift-version", "6", "-O", "-o", hb, filepath.Join(root, "tools", "pqvolt-se", "main.swift"))
			if b, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("swiftc: %v\n%s", err, b)
			}
			if helperBytes, err = os.ReadFile(hb); err != nil {
				t.Fatal(err)
			}
		}
	}

	for _, tc := range []struct {
		name, tag string
		key       *sign.PrivateKey
	}{
		{"pqvolt", "v1.0.25.3", suReleaseKey},
		{"pqvolt-dev", "dev", suDevKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ch, _, _ := release.ParseTag(tc.tag)

			b, _ := release.ParseBuild("1.0.25.3", "6", fmt.Sprintf("%040x", 6))
			m := &release.Manifest{Release: tc.tag, Channel: ch, Build: b}
			files := map[string][]byte{cliName: newBytes}
			if helperBytes != nil {
				files["pqvolt-se-"+platform] = helperBytes
			}
			for n, body := range files {
				s := sha256.Sum256(body)
				if err := m.AddAsset(n, hex.EncodeToString(s[:]), int64(len(body))); err != nil {
					t.Fatal(err)
				}
			}

			rj := m.Marshal()
			sig, err := release.SignReleaseJSON(tc.key, rj)
			if err != nil {
				t.Fatal(err)
			}
			files["release.json"], files["release.json.sig"] = rj, sig
			mux := http.NewServeMux()
			srv := httptest.NewServer(mux)
			defer srv.Close()
			dl := srv.URL + "/pqvolt/pqvolt/releases/download/" + tc.tag + "/"
			mux.HandleFunc("/repos/pqvolt/pqvolt/releases", func(w http.ResponseWriter, r *http.Request) {
				var as []string
				for n := range files {
					as = append(as, fmt.Sprintf(`{"name": %q, "browser_download_url": %q}`, n, dl+n))
				}
				fmt.Fprintf(w, `[{"tag_name": %q, "assets": [%s]}]`, tc.tag, strings.Join(as, ","))
			})
			mux.HandleFunc("/pqvolt/pqvolt/releases/download/", func(w http.ResponseWriter, r *http.Request) {
				b, ok := files[strings.TrimPrefix(r.URL.Path, "/pqvolt/pqvolt/releases/download/"+tc.tag+"/")]
				if !ok {
					http.NotFound(w, r)
					return
				}
				_, _ = w.Write(b)
			})
			gh := &selfupdate.GitHub{API: srv.URL, Repo: "pqvolt/pqvolt", Client: srv.Client(), DownloadPrefix: srv.URL + "/pqvolt/pqvolt/releases/download/"}

			dir := t.TempDir()
			exe := filepath.Join(dir, tc.name)
			old, _ := os.ReadFile(oldBin)
			if err := os.WriteFile(exe, old, 0o755); err != nil {
				t.Fatal(err)
			}
			se := filepath.Join(dir, "pqvolt-se")
			if helperBytes != nil {
				if err := os.WriteFile(se, []byte("#!/bin/sh\necho old helper\n"), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			// The old binary is running (blocked reading stdin) during the swap.
			running := exec.Command(exe, "release-key", "verify", "--family", "dev", "/dev/stdin")
			stdin, _ := running.StdinPipe()
			var rout bytes.Buffer
			running.Stdout, running.Stderr = &rout, &rout
			if err := running.Start(); err != nil {
				t.Fatal(err)
			}

			var out bytes.Buffer
			code, err := runSelfUpdate(context.Background(), &out, selfUpdateOptions{
				base: "v1.0.25.3", build: "5", commit: fmt.Sprintf("%040x", 5), source: gh,
				keys: []sign.PublicKey{tc.key.Public()}, exe: exe, home: t.TempDir(),
				platform: platform, variant: release.VariantPlain})
			if err != nil || code != 0 {
				t.Fatalf("self-update: %d %v\n%s", code, err, out.String())
			}
			t.Logf("%s", out.String())

			_, _ = io.WriteString(stdin, "{}")
			_ = stdin.Close()
			_ = running.Wait() // it fails (no .sig / empty slot); it must just exit, not crash
			if strings.Contains(rout.String(), "SIGKILL") || running.ProcessState == nil {
				t.Fatalf("old process: %s", rout.String())
			}
			v, err := exec.Command(exe, "--version").CombinedOutput()
			if err != nil || strings.TrimSpace(string(v)) != "pqvolt v1.0.25.3 (build 6, g0000000)" {
				t.Fatalf("new binary --version: %q %v", v, err)
			}
			fi, _ := os.Stat(exe)
			if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o755 {
				t.Fatalf("mode %v", fi.Mode())
			}
			want := 1
			if helperBytes != nil {
				want = 2
				v, err := exec.Command(se, "version").CombinedOutput()
				if err != nil || strings.TrimSpace(string(v)) != `{"version":"1"}` {
					t.Fatalf("new pqvolt-se version: %q %v", v, err)
				}
				if !strings.Contains(out.String(), "Also updated "+se) {
					t.Fatalf("output:\n%s", out.String())
				}
			}
			ents, _ := os.ReadDir(dir)
			if len(ents) != want {
				t.Fatalf("leftovers in %s: %v", dir, ents)
			}
			t.Logf("%s replaced: %s", exe, strings.TrimSpace(string(v)))
		})
	}
}
