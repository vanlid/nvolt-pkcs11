package pkcs11

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

var testNow = time.Date(2026, 12, 5, 14, 0, 0, 0, time.Local)

// newStore makes <dir>/config/pkcs11 with a couple of wolfPKCS11-like files.
func newStore(t *testing.T, files map[string]string) string {
	t.Helper()
	store := filepath.Join(t.TempDir(), "config", "pkcs11")
	if err := os.MkdirAll(store, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(store, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return store
}

var store21 = map[string]string{
	"wp11_token_0000000000000001":                "token-record",
	"wp11_obj_0000000000000001_0000000000000001": "rsa-key-blob",
	"wp11_obj_0000000000000001_0000000000000002": "nvolt-pq-seal-aes",
}

func prep(t *testing.T, store string, ver wolfVersion) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := prepareWolfTokenStoreAt(store, ver, testNow, &out)
	return out.String(), err
}

func wantBackupLine(path string) string {
	return "Backed up your TPM token store to " + path + ". wolfPKCS11 2.2 rewrites it, so pqvolt/nvolt rc1 and older cannot use the token afterwards (to go back, restore that folder).\n"
}

func assertSameTree(t *testing.T, a, b string) {
	t.Helper()
	ents, err := os.ReadDir(a)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if e.Name() == tokenFormatMarker {
			continue
		}
		x, err := os.ReadFile(filepath.Join(a, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		y, err := os.ReadFile(filepath.Join(b, e.Name()))
		if err != nil {
			t.Fatalf("backup is missing %s: %v", e.Name(), err)
		}
		if !bytes.Equal(x, y) {
			t.Fatalf("backup of %s differs", e.Name())
		}
	}
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func TestTokenStoreBackupOnFirst22Use(t *testing.T) {
	store := newStore(t, store21)
	out, err := prep(t, store, wolfVersion{2, 2})
	if err != nil {
		t.Fatal(err)
	}
	backup := store + ".backup-wolfpkcs11-2.1-20261205"
	if out != wantBackupLine(backup) {
		t.Fatalf("output:\n%q\nwant\n%q", out, wantBackupLine(backup))
	}
	assertSameTree(t, store, backup)
	if exists(filepath.Join(backup, tokenFormatMarker)) {
		t.Fatal("the backup carries the 2.2 format marker")
	}
	if !exists(store + ".backup-done") {
		t.Fatal("no backup-done marker")
	}
	if !exists(filepath.Join(store, tokenFormatMarker)) {
		t.Fatal("no format marker in the store")
	}
	// Once: a second open neither backs up nor prints.
	out, err = prep(t, store, wolfVersion{2, 2})
	if err != nil || out != "" {
		t.Fatalf("second prepare: out=%q err=%v", out, err)
	}
	ents, _ := os.ReadDir(filepath.Dir(store))
	n := 0
	for _, e := range ents {
		if strings.Contains(e.Name(), ".backup-wolfpkcs11-") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d backups, want 1", n)
	}
}

func TestTokenStoreBackupNumericSuffix(t *testing.T) {
	store := newStore(t, store21)
	base := store + ".backup-wolfpkcs11-2.1-20261205"
	if err := os.MkdirAll(base, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "keep"), []byte("older backup"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(base+"-2", 0o700); err != nil {
		t.Fatal(err)
	}
	out, err := prep(t, store, wolfVersion{2, 2})
	if err != nil {
		t.Fatal(err)
	}
	if out != wantBackupLine(base+"-3") {
		t.Fatalf("output %q", out)
	}
	assertSameTree(t, store, base+"-3")
	if b, _ := os.ReadFile(filepath.Join(base, "keep")); string(b) != "older backup" {
		t.Fatal("existing backup folder was touched")
	}
	if exists(filepath.Join(base, "wp11_token_0000000000000001")) {
		t.Fatal("copied into an existing backup folder")
	}
}

func TestTokenStoreFreshStoreNoBackup(t *testing.T) {
	for name, mk := range map[string]func(t *testing.T) string{
		"missing": func(t *testing.T) string { return filepath.Join(t.TempDir(), "config", "pkcs11") },
		"empty":   func(t *testing.T) string { return newStore(t, nil) },
	} {
		t.Run(name, func(t *testing.T) {
			store := mk(t)
			out, err := prep(t, store, wolfVersion{2, 2})
			if err != nil || out != "" {
				t.Fatalf("out=%q err=%v", out, err)
			}
			if !exists(filepath.Join(store, tokenFormatMarker)) {
				t.Fatal("a store born under 2.2 must get the format marker")
			}
			// Later, with objects in it, it is not mistaken for a 2.1 store.
			if err := os.WriteFile(filepath.Join(store, "wp11_token_0000000000000001"), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			out, err = prep(t, store, wolfVersion{2, 2})
			if err != nil || out != "" {
				t.Fatalf("second: out=%q err=%v", out, err)
			}
			if matches, _ := filepath.Glob(store + ".backup-*"); len(matches) != 0 {
				t.Fatalf("unexpected backup: %v", matches)
			}
		})
	}
}

func TestTokenStoreOldModuleUntouched(t *testing.T) {
	store := newStore(t, store21)
	out, err := prep(t, store, wolfVersion{2, 1})
	if err != nil || out != "" {
		t.Fatalf("out=%q err=%v", out, err)
	}
	if exists(filepath.Join(store, tokenFormatMarker)) || exists(store+".backup-done") {
		t.Fatal("a 2.1 module must not mark the store")
	}
	if matches, _ := filepath.Glob(store + ".backup-*"); len(matches) != 0 {
		t.Fatalf("unexpected backup: %v", matches)
	}
}

func TestTokenStoreBackupDoneMarkerPreventsRepeat(t *testing.T) {
	// E.g. the user restored the backup folder (no format marker in it) to go
	// back to rc1, then runs rc2 again: no second backup.
	store := newStore(t, store21)
	if err := os.WriteFile(store+".backup-done", []byte("earlier\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := prep(t, store, wolfVersion{2, 2})
	if err != nil || out != "" {
		t.Fatalf("out=%q err=%v", out, err)
	}
	if !exists(filepath.Join(store, tokenFormatMarker)) {
		t.Fatal("format marker not written")
	}
	if matches, _ := filepath.Glob(store + ".backup-wolfpkcs11-*"); len(matches) != 0 {
		t.Fatalf("unexpected backup: %v", matches)
	}
}

func TestTokenStoreUnknownVersionBacksUp(t *testing.T) {
	store := newStore(t, store21)
	out, err := prep(t, store, wolfVersion{})
	if err != nil {
		t.Fatal(err)
	}
	if out == "" {
		t.Fatal("an unidentified module must be treated as 2.2 (back up)")
	}
}

func TestTokenStoreBackupFailureFailsClosed(t *testing.T) {
	store := newStore(t, store21)
	orig := copyStoreFile
	t.Cleanup(func() { copyStoreFile = orig })
	copyStoreFile = func(src, dst string, mode os.FileMode) error { return errors.New("disk full") }

	out, err := prep(t, store, wolfVersion{2, 2})
	if err == nil {
		t.Fatal("want an error when the backup fails")
	}
	if !errors.Is(err, ErrTokenStoreBackup) || !strings.Contains(err.Error(), "disk full") || !strings.Contains(err.Error(), store) {
		t.Fatalf("error: %v", err)
	}
	if out != "" {
		t.Fatalf("printed %q on failure", out)
	}
	if exists(store+".backup-done") || exists(filepath.Join(store, tokenFormatMarker)) {
		t.Fatal("markers written although the backup failed")
	}
	if matches, _ := filepath.Glob(filepath.Join(filepath.Dir(store), "*backup*")); len(matches) != 0 {
		t.Fatalf("leftovers after a failed backup: %v", matches)
	}
	// The next attempt (problem fixed) backs up normally.
	copyStoreFile = orig
	if out, err := prep(t, store, wolfVersion{2, 2}); err != nil || out == "" {
		t.Fatalf("retry: out=%q err=%v", out, err)
	}
}

func TestTokenStoreBackupConcurrent(t *testing.T) {
	store := newStore(t, store21)
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		outs []string
	)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var b bytes.Buffer
			if err := prepareWolfTokenStoreAt(store, wolfVersion{2, 2}, testNow, &b); err != nil {
				t.Error(err)
			}
			mu.Lock()
			outs = append(outs, b.String())
			mu.Unlock()
		}()
	}
	wg.Wait()
	lines := 0
	for _, o := range outs {
		lines += strings.Count(o, "\n")
	}
	if lines != 1 {
		t.Fatalf("%d lines printed, want 1: %q", lines, outs)
	}
	if matches, _ := filepath.Glob(store + ".backup-wolfpkcs11-*"); len(matches) != 1 {
		t.Fatalf("backups: %v", matches)
	}
}

func TestTokenStoreEmptyPathIsNoop(t *testing.T) {
	if out, err := prep(t, "", wolfVersion{2, 2}); err != nil || out != "" {
		t.Fatalf("out=%q err=%v", out, err)
	}
}

// wolfModuleVersion reads the CK_INFO libraryVersion that follows the
// 32-byte libraryDescription "Implementation using wolfCrypt" in the module's
// data (verified on swtpm builds of 2.1 and 2.2).
func TestWolfModuleVersion(t *testing.T) {
	desc := append([]byte("Implementation using wolfCrypt"), 0, 0)
	mk := func(maj, min byte) []byte {
		b := append(bytes.Repeat([]byte{0xAA}, 100), desc...)
		b = append(b, maj, min)
		return append(b, bytes.Repeat([]byte{0x55}, 50)...)
	}
	if v := wolfModuleVersion(mk(2, 2)); v != (wolfVersion{2, 2}) {
		t.Fatalf("2.2: %v", v)
	}
	if v := wolfModuleVersion(mk(2, 1)); v != (wolfVersion{2, 1}) {
		t.Fatalf("2.1: %v", v)
	}
	if v := wolfModuleVersion([]byte("no info here")); v.known() {
		t.Fatalf("unknown: %v", v)
	}
	// Disagreeing copies: not trusted.
	if v := wolfModuleVersion(append(mk(2, 1), mk(2, 2)...)); v.known() {
		t.Fatalf("conflicting: %v", v)
	}
	if !(wolfVersion{2, 2}).rewritesStore() || (wolfVersion{2, 1}).rewritesStore() || !(wolfVersion{3, 0}).rewritesStore() || !(wolfVersion{}).rewritesStore() {
		t.Fatal("rewritesStore")
	}
}

// Several processes opening the module at once: one backup, one line. The
// test re-executes its own binary as the children.
func TestTokenStoreBackupCrossProcess(t *testing.T) {
	if os.Getenv("NVOLT_TOKENSTORE_CHILD") != "" {
		t.Skip("child")
	}
	store := newStore(t, store21)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	const n = 6
	outs := make([]bytes.Buffer, n)
	cmds := make([]*exec.Cmd, n)
	for i := range cmds {
		c := exec.Command(exe, "-test.run=^TestTokenStoreChild$", "-test.count=1")
		c.Env = append(os.Environ(), "NVOLT_TOKENSTORE_CHILD="+store)
		c.Stdout = &outs[i]
		c.Stderr = &outs[i]
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		cmds[i] = c
	}
	lines := 0
	for i, c := range cmds {
		if err := c.Wait(); err != nil {
			t.Fatalf("child %d: %v\n%s", i, err, outs[i].String())
		}
		lines += strings.Count(outs[i].String(), "Backed up your TPM token store to ")
	}
	if lines != 1 {
		t.Fatalf("%d backup lines across %d processes, want 1", lines, n)
	}
	if matches, _ := filepath.Glob(store + ".backup-wolfpkcs11-*"); len(matches) != 1 {
		t.Fatalf("backups: %v", matches)
	}
}

func TestTokenStoreChild(t *testing.T) {
	store := os.Getenv("NVOLT_TOKENSTORE_CHILD")
	if store == "" {
		t.Skip("helper for TestTokenStoreBackupCrossProcess")
	}
	if err := prepareWolfTokenStoreAt(store, wolfVersion{2, 2}, testNow, os.Stdout); err != nil {
		t.Fatal(err)
	}
}

// wolfPKCS11 2.2 cannot commit a store record whose staged path
// ("<store>/wp11_rsakey_priv_<16>_<16>.new") reaches 120 bytes: the store
// pass is dropped without an error (2.2 StoreBatchApply length check). A 2.2
// module is therefore refused on a store path longer than 64 bytes, before
// anything is written or backed up.
func TestTokenStorePathTooLongFor22(t *testing.T) {
	pad := func(n int) string {
		p := "/x/"
		for len(p) < n {
			p += "y"
		}
		return p[:n]
	}
	if err := checkWolfStorePath(pad(maxWolf22StorePath), wolfVersion{2, 2}); err != nil {
		t.Fatalf("%d-byte path refused: %v", maxWolf22StorePath, err)
	}
	err := checkWolfStorePath(pad(maxWolf22StorePath+1), wolfVersion{2, 2})
	if !errors.Is(err, ErrTokenStorePathTooLong) || !strings.Contains(err.Error(), "NVOLT_CONFIG") {
		t.Fatalf("%d-byte path: %v, want ErrTokenStorePathTooLong", maxWolf22StorePath+1, err)
	}
	if err := checkWolfStorePath(pad(maxWolf22StorePath+1), wolfVersion{}); err == nil {
		t.Fatal("unknown module version: want the check")
	}
	if err := checkWolfStorePath(pad(200), wolfVersion{2, 1}); err != nil {
		t.Fatalf("2.1 module: %v", err)
	}
	if err := checkWolfStorePath("", wolfVersion{2, 2}); err != nil {
		t.Fatalf("empty: %v", err)
	}
}

// The check runs before the backup step: nothing is touched.
func TestPrepareWolfTokenStorePathCheckFirst(t *testing.T) {
	store := newStore(t, store21) // t.TempDir() paths are long on every CI OS
	if len(store) <= maxWolf22StorePath {
		t.Skipf("temp path %s is short enough", store)
	}
	t.Setenv("WOLFPKCS11_TOKEN_PATH", store)
	if err := prepareWolfTokenStore(wolfVersion{2, 2}); !errors.Is(err, ErrTokenStorePathTooLong) {
		t.Fatalf("got %v", err)
	}
	if m, _ := filepath.Glob(store + ".backup*"); len(m) != 0 || exists(filepath.Join(store, tokenFormatMarker)) {
		t.Fatal("touched the store although the path is refused")
	}
}

// The backup rename, backup-done and the format marker are each followed by a
// directory fsync (rc2 row 54).
func TestTokenStoreFirst22UseSyncsDirs(t *testing.T) {
	store := newStore(t, store21)
	parent := filepath.Dir(store)
	backup := store + ".backup-wolfpkcs11-2.1-20261205"
	type ev struct {
		dir                string
		backup, done, mark bool
	}
	var evs []ev
	old := syncDir
	syncDir = func(d string) {
		evs = append(evs, ev{d, exists(backup), exists(store + ".backup-done"), exists(filepath.Join(store, tokenFormatMarker))})
	}
	defer func() { syncDir = old }()
	if _, err := prep(t, store, wolfVersion{2, 2}); err != nil {
		t.Fatal(err)
	}
	has := func(f func(ev) bool) bool {
		for _, e := range evs {
			if f(e) {
				return true
			}
		}
		return false
	}
	if !has(func(e ev) bool { return e.dir == parent && e.backup && !e.done && !e.mark }) {
		t.Errorf("no parent sync after the rename, before backup-done: %+v", evs)
	}
	if !has(func(e ev) bool { return e.dir == parent && e.done && !e.mark }) {
		t.Errorf("no parent sync after backup-done: %+v", evs)
	}
	if !has(func(e ev) bool { return e.dir == store && e.mark }) {
		t.Errorf("no store sync after the marker: %+v", evs)
	}
	if !has(func(e ev) bool { return e.dir != parent && e.dir != store && !e.backup }) {
		t.Errorf("copied tree not synced before the rename: %+v", evs)
	}
}
