package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Review rc1 M10: `pull --write` refuses a symlinked .env (a cloned repo
// could ship it pointing at a tracked or world-readable file) and leaves the
// file 0600 even when an older one was 0644.
func TestWriteEnvFileRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "published.txt")
	if err := os.WriteFile(target, []byte("public\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, ".env")
	if err := os.Symlink(target, link); err != nil {
		t.Skip("symlinks not available:", err)
	}
	err := writeEnvFile(link, "A='secret'\n")
	if err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("err = %v, want a symlink refusal", err)
	}
	if b, _ := os.ReadFile(target); string(b) != "public\n" {
		t.Fatalf("link target changed: %q", b)
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("link replaced: %v", err)
	}
}

func TestWriteEnvFileMode0600(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, ".env")
	if err := os.WriteFile(f, []byte("OLD=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeEnvFile(f, "A='secret'\n"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(f)
	if err != nil || string(b) != "A='secret'\n" {
		t.Fatalf("content %q %v", b, err)
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(f)
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v, want 0600", fi.Mode().Perm())
		}
	}
	// a new file is 0600 too
	g := filepath.Join(dir, ".env.prod")
	if err := writeEnvFile(g, "B='x'\n"); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(g); fi.Mode().Perm() != 0o600 {
			t.Fatalf("new file mode %v", fi.Mode().Perm())
		}
	}
	// a directory named .env is refused
	d := filepath.Join(dir, "sub")
	os.Mkdir(d, 0o700)
	if err := writeEnvFile(d, "C='x'\n"); err == nil {
		t.Fatal("directory accepted")
	}
}
