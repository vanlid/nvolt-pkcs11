//go:build pkcs11

package pkcs11

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/iluxav/nvolt/internal/testhome"
)

// Open("embedded") runs the 2.2 backup step before loading the module, and a
// failed backup means no module is loaded at all (fail closed).
func TestOpenEmbeddedFailsClosedWhenBackupFails(t *testing.T) {
	// A short store path (t.TempDir() can exceed maxWolf22StorePath).
	base, err := os.MkdirTemp(shortTempRoot(), "nv")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	store := filepath.Join(base, "pkcs11")
	if err := os.MkdirAll(store, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range store21 {
		if err := os.WriteFile(filepath.Join(store, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if len(store) > maxWolf22StorePath {
		t.Skipf("no short temp dir here (%s)", store)
	}
	t.Setenv("WOLFPKCS11_TOKEN_PATH", store)
	testhome.Set(t, t.TempDir())            // os.UserCacheDir on darwin
	t.Setenv("XDG_CACHE_HOME", t.TempDir()) // ... on linux
	t.Setenv("LOCALAPPDATA", t.TempDir())   // ... on windows

	origBytes, origCopy, origOut := embeddedModuleBytes, copyStoreFile, tokenStoreNotice
	t.Cleanup(func() { embeddedModuleBytes, copyStoreFile, tokenStoreNotice = origBytes, origCopy, origOut })
	// A fake "module": a 2.2 CK_INFO and nothing loadable.
	embeddedModuleBytes = append(append([]byte("not a library "), wolfInfoDesc...), 2, 2)
	copyStoreFile = func(string, string, os.FileMode) error { return errors.New("read-only disk") }
	tokenStoreNotice = new(discard)

	var m *Module

	t.Setenv("NVOLT_TEST_BUILTIN_MODULE", "1") // a fake built-in module and a temp store
	m, err = Open(embeddedModuleSentinel)
	if m != nil {
		_ = m.Close()
	}
	if !errors.Is(err, ErrTokenStoreBackup) {
		t.Fatalf("Open: %v, want ErrTokenStoreBackup", err)
	}
	if _, err := os.Stat(filepath.Join(store, tokenFormatMarker)); err == nil {
		t.Fatal("format marker written although the backup failed")
	}

	// With the backup working, the step passes and Open goes on to load the
	// (fake) library, which then fails for its own reason.
	copyStoreFile = origCopy
	_, err = Open(embeddedModuleSentinel)
	if err == nil || errors.Is(err, ErrTokenStoreBackup) {
		t.Fatalf("Open after a good backup: %v, want a load error", err)
	}
	if _, err := os.Stat(store + ".backup-done"); err != nil {
		t.Fatal("backup not made before the load")
	}
}

// shortTempRoot is /tmp where it exists (short on every unix), else the OS
// temp dir.
func shortTempRoot() string {
	if fi, err := os.Stat("/tmp"); err == nil && fi.IsDir() {
		return "/tmp"
	}
	return os.TempDir()
}

type discard struct{}

func (*discard) Write(p []byte) (int, error) { return len(p), nil }
