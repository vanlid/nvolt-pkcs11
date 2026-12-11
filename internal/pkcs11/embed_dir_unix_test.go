//go:build unix

package pkcs11

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Review rc1 M12: the module is never extracted into (and loaded from) a
// directory another user can write to.
func TestMaterializeModuleRefusesSharedDir(t *testing.T) {
	data := []byte("module bytes")

	// a world-writable parent (like /tmp) is refused
	shared := filepath.Join(t.TempDir(), "shared")
	if err := os.Mkdir(shared, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := materializeModule(filepath.Join(shared, "nvolt"), data); err == nil || !strings.Contains(err.Error(), "writable by all users") {
		t.Fatalf("world-writable parent: %v", err)
	}

	// a link as the extraction dir is refused
	base := t.TempDir()
	real := t.TempDir()
	if err := os.Symlink(real, filepath.Join(base, "nvolt")); err != nil {
		t.Fatal(err)
	}
	if _, err := materializeModule(filepath.Join(base, "nvolt"), data); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("linked dir: %v", err)
	}
	if es, _ := os.ReadDir(real); len(es) != 0 {
		t.Fatalf("written through the link: %v", es)
	}

	// an own extraction dir with group/other write (an older pqvolt's 0775)
	// is made private, then used
	own := filepath.Join(t.TempDir(), "nvolt")
	if err := os.Mkdir(own, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(own, 0o777); err != nil {
		t.Fatal(err)
	}
	p, err := materializeModule(own, data)
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(own); fi.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v, want 0700", fi.Mode().Perm())
	}
	// a link planted at the module path is replaced, not followed
	other := filepath.Join(t.TempDir(), "evil.so")
	if err := os.WriteFile(other, data, 0o755); err != nil {
		t.Fatal(err)
	}
	os.Remove(p)
	if err := os.Symlink(other, p); err != nil {
		t.Fatal(err)
	}
	if _, err := materializeModule(own, data); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(p); err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("module path still a link: %v", err)
	}
}

func TestModuleCacheDirNoTempFallback(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv("XDG_CACHE_HOME", "")
	if d, err := moduleCacheDir(); err == nil {
		t.Fatalf("got %q, want an error (no shared temp dir fallback)", d)
	}
}
