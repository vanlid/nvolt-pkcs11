package selfupdate

import (
	"os"
	"path/filepath"
	"testing"
)

func writeFile(t *testing.T, p, s string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(s), 0o755); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The Windows swap, exercised on any OS: the running exe is renamed aside to
// <exe>.old, the new file takes its name.
func TestRenameAside(t *testing.T) {
	dir := t.TempDir()
	exe, nw := filepath.Join(dir, "pqvolt.exe"), filepath.Join(dir, ".new")
	writeFile(t, exe, "old")
	writeFile(t, nw, "new")
	if err := renameAside(nw, exe); err != nil {
		t.Fatal(err)
	}
	if readFile(t, exe) != "new" || readFile(t, exe+".old") != "old" {
		t.Fatal("swap did not happen")
	}
	assertOnly(t, dir, "pqvolt.exe", "pqvolt.exe.old")

	// A second update replaces the leftover .old of the first.
	writeFile(t, nw, "newer")
	if err := renameAside(nw, exe); err != nil {
		t.Fatal(err)
	}
	if readFile(t, exe) != "newer" || readFile(t, exe+".old") != "new" {
		t.Fatal("second swap did not happen")
	}
}

func TestRenameAsideRollsBack(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "pqvolt.exe")
	writeFile(t, exe, "old")
	// The new file is missing: the second rename fails, the old exe is put back.
	if err := renameAside(filepath.Join(dir, "missing"), exe); err == nil {
		t.Fatal("swap with a missing new file did not fail")
	}
	if readFile(t, exe) != "old" {
		t.Fatal("old exe not restored")
	}
	assertOnly(t, dir, "pqvolt.exe")
}

func TestCleanupOld(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "pqvolt.exe")
	writeFile(t, exe, "x")
	writeFile(t, exe+".old", "x")
	writeFile(t, exe+".old-123", "x")
	writeFile(t, filepath.Join(dir, "other.old"), "x")
	cleanupOld(exe, "windows")
	assertOnly(t, dir, "other.old", "pqvolt.exe")
}

// Only the Windows swap leaves <exe>.old behind; on Unix a pqvolt.old is the
// user's own file (e.g. a manual backup) and stays.
func TestCleanupOldOnlyOnWindows(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "pqvolt")
	writeFile(t, exe, "x")
	writeFile(t, exe+".old", "backup")
	writeFile(t, exe+".old-1", "backup")
	cleanupOld(exe, "linux")
	cleanupOld(exe, "darwin")
	assertOnly(t, dir, "pqvolt", "pqvolt.old", "pqvolt.old-1")
}

func TestReplaceUnix(t *testing.T) {
	dir := t.TempDir()
	exe, nw := filepath.Join(dir, "pqvolt"), filepath.Join(dir, ".new")
	writeFile(t, exe, "old")
	writeFile(t, nw, "new")
	if err := replaceFile(nw, exe, "linux"); err != nil {
		t.Fatal(err)
	}
	if readFile(t, exe) != "new" {
		t.Fatal("not replaced")
	}
	assertOnly(t, dir, "pqvolt")
}
