// Package testhome keeps tests away from the real home directory of whoever
// runs `go test`.
//
// The product resolves ~/.nvolt with os.UserHomeDir, which reads HOME on unix
// but USERPROFILE on Windows, so t.Setenv("HOME", dir) alone isolates nothing
// on Windows. Set points every home and config/cache variable at dir; Main
// (a package's TestMain) points them all at an empty guard directory first, so
// a test that forgets Set never reaches the real home, and fails the package
// loudly if anything was written to the guard.
package testhome

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/testguard"
)

// guardEnv marks a process (and the test-binary children it re-executes)
// whose home variables already point at a guard directory.
const guardEnv = "NVOLT_TESTHOME_GUARD"

// Set points HOME, USERPROFILE (and on Windows HOMEDRIVE/HOMEPATH, APPDATA,
// LOCALAPPDATA) at dir, clears XDG_CONFIG_HOME/XDG_CACHE_HOME and unsets the
// NVOLT_CONFIG/PQVOLT_CONFIG overrides, for the rest of the test. It fails the
// test if os.UserHomeDir does not then resolve to dir.
func Set(t testing.TB, dir string) {
	t.Helper()
	for k, v := range vars(dir) {
		t.Setenv(k, v)
	}
	t.Setenv("NVOLT_CONFIG", "")
	t.Setenv("PQVOLT_CONFIG", "")
	if got, err := os.UserHomeDir(); err != nil || got != dir {
		t.Fatalf("testhome.Set(%q): os.UserHomeDir() = %q, %v", dir, got, err)
	}
}

func vars(dir string) map[string]string {
	m := map[string]string{"HOME": dir, "USERPROFILE": dir, "XDG_CONFIG_HOME": "", "XDG_CACHE_HOME": ""}
	if runtime.GOOS == "windows" {
		vol := filepath.VolumeName(dir)
		m["HOMEDRIVE"] = vol
		m["HOMEPATH"] = strings.TrimPrefix(dir, vol)
		m["APPDATA"] = filepath.Join(dir, "AppData", "Roaming")
		m["LOCALAPPDATA"] = filepath.Join(dir, "AppData", "Local")
	}
	return m
}

// Main is a package's TestMain: func TestMain(m *testing.M) { testhome.Main(m) }.
func Main(m *testing.M) {
	os.Exit(run(m))
}

func run(m *testing.M) int {
	// The test-binary marker the hardware guards check (internal/testguard:
	// no real FIDO2 key, no real PKCS#11 token); child processes inherit it.
	os.Setenv(testguard.MarkerEnv, "1")
	if os.Getenv(guardEnv) != "" {
		return m.Run() // a re-executed test binary: the parent set up the guard
	}
	real, _ := os.UserHomeDir()
	// Keep the go tool's own state where it was (tests that run `go build`).
	if os.Getenv("GOCACHE") == "" {
		if c, err := os.UserCacheDir(); err == nil {
			os.Setenv("GOCACHE", filepath.Join(c, "go-build"))
		}
	}
	if os.Getenv("GOENV") == "" {
		if c, err := os.UserConfigDir(); err == nil {
			os.Setenv("GOENV", filepath.Join(c, "go", "env"))
		}
	}
	if os.Getenv("GOPATH") == "" && real != "" {
		os.Setenv("GOPATH", filepath.Join(real, "go"))
	}
	guard, err := os.MkdirTemp("", "nvolt-testhome-guard-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "testhome:", err)
		return 2
	}
	defer os.RemoveAll(guard)
	for k, v := range vars(guard) {
		os.Setenv(k, v)
	}
	os.Setenv(guardEnv, guard)
	if got, err := os.UserHomeDir(); err != nil || got != guard || (real != "" && got == real) {
		fmt.Fprintf(os.Stderr, "testhome: FAIL: home still resolves to %q (%v), want the guard %q\n", got, err, guard)
		return 2
	}
	// The go tool may record telemetry under the (guard) config dir; that is
	// not the product's state.
	goCfg := ""
	if c, err := os.UserConfigDir(); err == nil {
		goCfg = filepath.Join(c, "go")
	}

	code := m.Run()

	var written []string
	filepath.WalkDir(guard, func(p string, d fs.DirEntry, err error) error {
		if p == guard || err != nil {
			return nil
		}
		if p == goCfg || strings.HasPrefix(p, goCfg+string(filepath.Separator)) {
			return nil
		}
		if d.IsDir() && strings.HasPrefix(goCfg, p+string(filepath.Separator)) {
			return nil // a parent of the go tool's config dir
		}
		written = append(written, p)
		return nil
	})
	if len(written) > 0 {
		fmt.Fprintf(os.Stderr, "\ntesthome: FAIL: tests wrote to the default home directory instead of calling testhome.Set "+
			"(on a developer machine this would have been the REAL home, %s):\n  %s\n", real, strings.Join(written, "\n  "))
		if code == 0 {
			code = 1
		}
	}
	return code
}
