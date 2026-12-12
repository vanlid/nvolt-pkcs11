package selfupdate

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/release"
)

// U16 (rc1): self-update replaces everything the release installed next to
// pqvolt and nothing else. Temp dirs and the in-memory release source only;
// goos is a parameter, so the macOS and Windows rules run on any OS.

// companionPlan: a release v1.0.25.3 (build 20) with the CLI binary of
// platform and, when withHelper, the macOS Secure Enclave helper(s).
func companionPlan(t *testing.T, platform string, files map[string][]byte) (*fakeSource, *Plan) {
	t.Helper()
	src := &fakeSource{}
	src.addRelease(rel{tag: "v1.0.25.3", base: "1.0.25.3", n: 20, bins: files})
	u := newUpdater(t, src, "1.0.25.2", 10, release.FamilyRelease, release.Stable, release.VariantPlain)
	u.Platform = platform
	p, err := u.Check(context.Background())
	if err != nil || !p.UpdateAvailable() {
		t.Fatalf("%+v %v", p, err)
	}
	return src, p
}

func macFiles() map[string][]byte {
	return map[string][]byte{
		"pqvolt-darwin-arm64":    []byte("new pqvolt"),
		"pqvolt-se-darwin-arm64": []byte("new helper"),
		"pqvolt-se-darwin-amd64": []byte("intel helper"),
	}
}

// macInstall: <dir>/pqvolt (0755) and, when se != "", <dir>/pqvolt-se.
func macInstall(t *testing.T, se string) (dir, exe string) {
	t.Helper()
	dir = t.TempDir()
	exe = filepath.Join(dir, "pqvolt")
	writeFile(t, exe, "old pqvolt")
	if se != "" {
		if err := os.WriteFile(filepath.Join(dir, SEHelperName), []byte(se), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return dir, exe
}

func TestApplyMacReplacesTheSEHelper(t *testing.T) {
	src, p := companionPlan(t, "darwin-arm64", macFiles())
	dir, exe := macInstall(t, "old helper")
	res, err := apply(context.Background(), src, p, exe, "darwin")
	if err != nil {
		t.Fatal(err)
	}
	se := filepath.Join(dir, SEHelperName)
	if readFile(t, exe) != "new pqvolt" || readFile(t, se) != "new helper" {
		t.Fatalf("pqvolt %q, pqvolt-se %q", readFile(t, exe), readFile(t, se))
	}
	if fi, _ := os.Stat(se); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o700 {
		t.Errorf("pqvolt-se mode %v, want its old 0700", fi.Mode())
	}
	if strings.Join(res.Replaced, ",") != se+","+exe || len(res.Notes) != 0 {
		t.Errorf("result %+v", res)
	}
	assertOnly(t, dir, "pqvolt", "pqvolt-se")
}

// No pqvolt-se there (a source install, or Linux-style use): only pqvolt;
// nothing is created and the helper is not even downloaded.
func TestApplyMacWithoutHelperInstalled(t *testing.T) {
	src, p := companionPlan(t, "darwin-arm64", macFiles())
	dir, exe := macInstall(t, "")
	res, err := apply(context.Background(), src, p, exe, "darwin")
	if err != nil {
		t.Fatal(err)
	}
	if readFile(t, exe) != "new pqvolt" || len(res.Replaced) != 1 || len(res.Notes) != 0 {
		t.Fatalf("result %+v", res)
	}
	for _, u := range src.fetched {
		if strings.Contains(u, "pqvolt-se") {
			t.Errorf("downloaded %s", u)
		}
	}
	assertOnly(t, dir, "pqvolt")
}

// A symlinked pqvolt-se (the user's own build) is not ours: left, with a note.
func TestApplyMacLeavesASymlinkedHelper(t *testing.T) {
	src, p := companionPlan(t, "darwin-arm64", macFiles())
	dir, exe := macInstall(t, "")
	own := filepath.Join(t.TempDir(), "my-se")
	writeFile(t, own, "my build")
	if err := os.Symlink(own, filepath.Join(dir, SEHelperName)); err != nil {
		t.Fatal(err)
	}
	res, err := apply(context.Background(), src, p, exe, "darwin")
	if err != nil {
		t.Fatal(err)
	}
	if readFile(t, own) != "my build" || readFile(t, exe) != "new pqvolt" {
		t.Fatal("symlink target changed or pqvolt not updated")
	}
	if len(res.Notes) != 1 || !strings.Contains(res.Notes[0], "not a regular file") {
		t.Errorf("notes %v", res.Notes)
	}
}

// A release without a helper (or none for this arch): pqvolt only, with a note.
func TestApplyMacReleaseWithoutHelper(t *testing.T) {
	src, p := companionPlan(t, "darwin-arm64", map[string][]byte{"pqvolt-darwin-arm64": []byte("new pqvolt")})
	dir, exe := macInstall(t, "old helper")
	res, err := apply(context.Background(), src, p, exe, "darwin")
	if err != nil {
		t.Fatal(err)
	}
	if readFile(t, exe) != "new pqvolt" || readFile(t, filepath.Join(dir, SEHelperName)) != "old helper" {
		t.Fatal("wrong files")
	}
	if len(res.Notes) != 1 || !strings.Contains(res.Notes[0], "has no Secure Enclave helper for darwin-arm64") {
		t.Errorf("notes %v", res.Notes)
	}
}

// The helper is verified like pqvolt: a wrong sha256 or size stops the whole
// update before anything is replaced.
func TestApplyMacRefusesABadHelper(t *testing.T) {
	for _, body := range [][]byte{bytes.Repeat([]byte("x"), len("new helper")), []byte("short"), []byte("new helper and more")} {
		src, p := companionPlan(t, "darwin-arm64", macFiles())
		src.files["https://dl/v1.0.25.3/pqvolt-se-darwin-arm64"] = body
		dir, exe := macInstall(t, "old helper")
		if _, err := apply(context.Background(), src, p, exe, "darwin"); err == nil {
			t.Fatalf("helper %q accepted", body)
		}
		if readFile(t, exe) != "old pqvolt" || readFile(t, filepath.Join(dir, SEHelperName)) != "old helper" {
			t.Fatal("a file changed although the helper failed its check")
		}
		assertOnly(t, dir, "pqvolt", "pqvolt-se")
	}
}

// release.json lists the helper but the release has no such file: refused.
func TestApplyMacHelperListedButMissing(t *testing.T) {
	src, p := companionPlan(t, "darwin-arm64", macFiles())
	var kept []ReleaseAsset
	for _, a := range p.Release.Assets {
		if a.Name != "pqvolt-se-darwin-arm64" {
			kept = append(kept, a)
		}
	}
	p.Release.Assets = kept
	dir, exe := macInstall(t, "old helper")
	_, err := apply(context.Background(), src, p, exe, "darwin")
	if err == nil || !strings.Contains(err.Error(), "no such file") {
		t.Fatalf("err = %v", err)
	}
	if readFile(t, exe) != "old pqvolt" {
		t.Fatal("pqvolt changed")
	}
	assertOnly(t, dir, "pqvolt", "pqvolt-se")
}

// injectRename makes the rename of a new temp file onto target fail.
func injectRename(t *testing.T, target string) {
	t.Helper()
	rename = func(oldp, newp string) error {
		if newp == target && strings.Contains(filepath.Base(oldp), ".pqvolt-update-") {
			return errors.New("injected rename failure")
		}
		return os.Rename(oldp, newp)
	}
	t.Cleanup(func() { rename = os.Rename })
}

// Replacing pqvolt fails after pqvolt-se was replaced: both are rolled back.
func TestApplyMacRollsBackTheHelper(t *testing.T) {
	src, p := companionPlan(t, "darwin-arm64", macFiles())
	dir, exe := macInstall(t, "old helper")
	injectRename(t, exe)
	_, err := apply(context.Background(), src, p, exe, "darwin")
	if err == nil || !strings.Contains(err.Error(), "put back") {
		t.Fatalf("err = %v", err)
	}
	if readFile(t, exe) != "old pqvolt" || readFile(t, filepath.Join(dir, SEHelperName)) != "old helper" {
		t.Fatalf("not rolled back: pqvolt %q, pqvolt-se %q", readFile(t, exe), readFile(t, filepath.Join(dir, SEHelperName)))
	}
	assertOnly(t, dir, "pqvolt", "pqvolt-se")
}

// Replacing pqvolt-se fails (first): pqvolt is not touched either.
func TestApplyMacHelperFailureKeepsPqvolt(t *testing.T) {
	src, p := companionPlan(t, "darwin-arm64", macFiles())
	dir, exe := macInstall(t, "old helper")
	injectRename(t, filepath.Join(dir, SEHelperName))
	if _, err := apply(context.Background(), src, p, exe, "darwin"); err == nil {
		t.Fatal("no error")
	}
	if readFile(t, exe) != "old pqvolt" || readFile(t, filepath.Join(dir, SEHelperName)) != "old helper" {
		t.Fatal("a file changed")
	}
	assertOnly(t, dir, "pqvolt", "pqvolt-se")

	// No hard link possible (backup): refused before anything changes.
	link = func(string, string) error { return errors.New("no links here") }
	t.Cleanup(func() { link = os.Link })
	rename = os.Rename
	if _, err := apply(context.Background(), src, p, exe, "darwin"); err == nil || !strings.Contains(err.Error(), "keeping a backup") {
		t.Fatalf("err = %v", err)
	}
	if readFile(t, exe) != "old pqvolt" || readFile(t, filepath.Join(dir, SEHelperName)) != "old helper" {
		t.Fatal("a file changed")
	}
	assertOnly(t, dir, "pqvolt", "pqvolt-se")
}

func winFiles() map[string][]byte {
	return map[string][]byte{"pqvolt-windows-amd64.exe": []byte("new exe")}
}

// winInstall: <dir>/<run> and <dir>/<other> with the given contents
// ("" = no such file).
func winInstall(t *testing.T, run, runBody, other, otherBody string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, run), runBody)
	if otherBody != "" {
		writeFile(t, filepath.Join(dir, other), otherBody)
	}
	return dir, filepath.Join(dir, run)
}

// nvolt.exe that is install.sh's copy of pqvolt.exe gets the new bytes too
// (rename-aside like pqvolt.exe); CleanupOld later removes both .old files.
func TestApplyWindowsReplacesTheNvoltCopy(t *testing.T) {
	src, p := companionPlan(t, "windows-amd64", winFiles())
	dir, exe := winInstall(t, "pqvolt.exe", "old exe", "nvolt.exe", "old exe")
	res, err := apply(context.Background(), src, p, exe, "windows")
	if err != nil {
		t.Fatal(err)
	}
	if readFile(t, exe) != "new exe" || readFile(t, filepath.Join(dir, "nvolt.exe")) != "new exe" || len(res.Replaced) != 2 {
		t.Fatalf("result %+v", res)
	}
	assertOnly(t, dir, "nvolt.exe", "nvolt.exe.old", "pqvolt.exe", "pqvolt.exe.old")
	cleanupOld(exe, "windows")
	assertOnly(t, dir, "nvolt.exe", "pqvolt.exe")
}

// Run as nvolt.exe: pqvolt.exe is the copy to replace.
func TestApplyWindowsRunAsNvolt(t *testing.T) {
	src, p := companionPlan(t, "windows-amd64", winFiles())
	dir, exe := winInstall(t, "nvolt.exe", "old exe", "pqvolt.exe", "old exe")
	if _, err := apply(context.Background(), src, p, exe, "windows"); err != nil {
		t.Fatal(err)
	}
	if readFile(t, exe) != "new exe" || readFile(t, filepath.Join(dir, "pqvolt.exe")) != "new exe" {
		t.Fatal("not both replaced")
	}
}

// An nvolt.exe that is not a copy (the user's own, an old nvolt) is left
// alone, with a note; so is pqvolt-se on Windows, and anything on Linux.
func TestApplyWindowsLeavesAnotherNvolt(t *testing.T) {
	src, p := companionPlan(t, "windows-amd64", winFiles())
	dir, exe := winInstall(t, "pqvolt.exe", "old exe", "nvolt.exe", "something else")
	writeFile(t, filepath.Join(dir, SEHelperName), "helper")
	res, err := apply(context.Background(), src, p, exe, "windows")
	if err != nil {
		t.Fatal(err)
	}
	if readFile(t, filepath.Join(dir, "nvolt.exe")) != "something else" || readFile(t, filepath.Join(dir, SEHelperName)) != "helper" {
		t.Fatal("touched a file that is not ours")
	}
	if len(res.Notes) != 1 || !strings.Contains(res.Notes[0], "not a copy of pqvolt.exe") {
		t.Errorf("notes %v", res.Notes)
	}
	// pqvolt-dev.exe has no alias.
	dir2, exe2 := winInstall(t, "pqvolt-dev.exe", "old exe", "nvolt.exe", "old exe")
	if res, err := apply(context.Background(), src, p, exe2, "windows"); err != nil || len(res.Replaced) != 1 || readFile(t, filepath.Join(dir2, "nvolt.exe")) != "old exe" {
		t.Fatalf("pqvolt-dev.exe: %+v %v", res, err)
	}
}

func TestApplyLinuxReplacesOnlyPqvolt(t *testing.T) {
	src := &fakeSource{}
	src.addRelease(rel{tag: "v1.0.25.3", base: "1.0.25.3", n: 20, bins: map[string][]byte{
		"pqvolt-linux-amd64": []byte("new"), "pqvolt-se-darwin-arm64": []byte("helper"),
	}})
	p, err := newUpdater(t, src, "1.0.25.2", 10, release.FamilyRelease, release.Stable, release.VariantPlain).Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	exe := filepath.Join(dir, "pqvolt")
	writeFile(t, exe, "old")
	writeFile(t, filepath.Join(dir, SEHelperName), "helper")
	writeFile(t, filepath.Join(dir, "nvolt.exe"), "old")
	res, err := apply(context.Background(), src, p, exe, "linux")
	if err != nil || len(res.Replaced) != 1 || len(res.Notes) != 0 {
		t.Fatalf("%+v %v", res, err)
	}
	if readFile(t, filepath.Join(dir, SEHelperName)) != "helper" || readFile(t, filepath.Join(dir, "nvolt.exe")) != "old" {
		t.Fatal("touched another file")
	}
}

// pqvolt.exe's swap fails after nvolt.exe was replaced: nvolt.exe is put back.
func TestApplyWindowsRollsBackTheNvoltCopy(t *testing.T) {
	src, p := companionPlan(t, "windows-amd64", winFiles())
	dir, exe := winInstall(t, "pqvolt.exe", "old exe", "nvolt.exe", "old exe")
	injectRename(t, exe)
	_, err := apply(context.Background(), src, p, exe, "windows")
	if err == nil || !strings.Contains(err.Error(), "put back") {
		t.Fatalf("err = %v", err)
	}
	if readFile(t, exe) != "old exe" || readFile(t, filepath.Join(dir, "nvolt.exe")) != "old exe" {
		t.Fatal("not rolled back")
	}
	assertOnly(t, dir, "nvolt.exe", "pqvolt.exe")
}
