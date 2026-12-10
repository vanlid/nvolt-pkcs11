//go:build linux && pkcs11

package cli

import (
	"bytes"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iluxav/nvolt/internal/hsmtest"
)

// TestSwtpmTokenStoreMigration (rc2 item 19 B): a token store written by a
// wolfPKCS11 2.1 build is backed up once, with one line, by the first 2.2
// build that opens it; the 2.2 build then works on the (rewritten) store, and
// the backup still works with the 2.1 build.
//
// Needs both modules: NVOLT_SWTPM_MODULE (the current pins, 2.2) and
// NVOLT_SWTPM_MODULE_OLD (2.1), i.e.
//
//	WOLF_PINS_OLD=<2.1 versions.env> scripts/swtpm-test.sh scripts/swtpm-ci-tests.sh migrate
//
// Two pqvolt binaries are built with -tags "pkcs11 tpm_embed", one embedding
// each module, so both use the built-in module ("embedded") and the store the
// CLI derives from NVOLT_CONFIG (<config>/pkcs11), like a user upgrading from
// rc1 to rc2.
func TestSwtpmTokenStoreMigration(t *testing.T) {
	_, pin := hsmtest.Swtpm(t)
	oldMod := os.Getenv("NVOLT_SWTPM_MODULE_OLD")
	if oldMod == "" {
		t.Skip("set NVOLT_SWTPM_MODULE_OLD (WOLF_PINS_OLD=<2.1 versions.env> scripts/swtpm-test.sh) to run the 2.1 -> 2.2 store test")
	}
	if testing.Short() {
		t.Skip("builds two binaries; skipped in -short")
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	// A short base dir: wolfPKCS11 caps store paths at 120 bytes
	// (WP11_STORE_MAX_PATH, non-NSS), and t.TempDir() names are long enough
	// to push "<store>/wp11_rsakey_priv_<id>_<id>" plus its temp suffix over it.
	tmp, err := os.MkdirTemp("", "mig")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmp) })
	bin21 := filepath.Join(tmp, "pqvolt-2.1")
	bin22 := filepath.Join(tmp, "pqvolt-2.2")
	buildEmbedding(t, root, oldMod, bin21)
	buildEmbedding(t, root, "", bin22)

	home := filepath.Join(tmp, "home")
	cfg := filepath.Join(home, ".nvolt")
	store := filepath.Join(cfg, "pkcs11")
	vaultDir := filepath.Join(tmp, "project")
	for _, d := range []string{home, vaultDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	baseEnv := []string{}
	for _, kv := range os.Environ() {
		switch strings.SplitN(kv, "=", 2)[0] {
		case "HOME", "NVOLT_CONFIG", "PQVOLT_CONFIG", "WOLFPKCS11_TOKEN_PATH":
			continue
		}
		baseEnv = append(baseEnv, kv)
	}
	baseEnv = append(baseEnv, "HOME="+home, "NVOLT_CONFIG="+cfg, "NVOLT_PKCS11_PIN="+pin, "NO_COLOR=1")
	// WOLFPKCS11_TOKEN_PATH unset: the CLI points the module at <config>/pkcs11.
	envDefault := append(append([]string{}, baseEnv...), "WOLFPKCS11_TOKEN_PATH=")

	exe := func(bin string, env []string, args ...string) (string, error) {
		t.Helper()
		cmd := exec.Command(bin, args...)
		cmd.Dir = vaultDir
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		t.Logf("$ %s %s\n%s", filepath.Base(bin), strings.Join(args, " "), out)
		return string(out), err
	}
	run := func(bin string, env []string, args ...string) string {
		t.Helper()
		out, err := exe(bin, env, args...)
		if err != nil {
			t.Fatalf("%s %s: %v", filepath.Base(bin), strings.Join(args, " "), err)
		}
		return out
	}
	const backupMsg = "Backed up your TPM token store to "
	show := `printf 'got:%s:%s:%s\n' "$MIG_A" "$MIG_B" "$MIG_C"`

	// 1. rc1-like: the 2.1 build makes the RSA key and the PQ seal key.
	uri := "pkcs11:token=wolfPKCS11;id=%63;type=private"
	enroll := []string{"--pkcs11", "--pkcs11-module", "embedded", "--pkcs11-uri", uri, "--pkcs11-pin-mode", "env"}
	run(bin21, envDefault, "pkcs11", "generate", "--pkcs11-module", "embedded", "--token", "wolfPKCS11",
		"--label", "nvolt-mig", "--id", "63", "--bits", "2048", "--pkcs11-pin-mode", "env")
	run(bin21, envDefault, append([]string{"init", "--unsigned"}, enroll...)...)
	run(bin21, envDefault, "push", "-k", "MIG_A=one")
	run(bin21, envDefault, "machine", "upgrade", "--sealer", "tpm")
	run(bin21, envDefault, "push", "-k", "MIG_B=two")
	if out := run(bin21, envDefault, "run", "-c", show); !strings.Contains(out, "got:one:two:") || strings.Contains(out, backupMsg) {
		t.Fatalf("2.1 build: unexpected run output:\n%s", out)
	}
	if m, _ := filepath.Glob(store + ".backup*"); len(m) != 0 {
		t.Fatalf("the 2.1 build made a backup: %v", m)
	}
	if _, err := os.Stat(filepath.Join(store, ".pqvolt-token-format")); err == nil {
		t.Fatal("the 2.1 build wrote the 2.2 format marker")
	}
	snapshot := readTree(t, store)
	if len(snapshot) == 0 {
		t.Fatal("the 2.1 build left an empty token store")
	}

	// 2. First 2.2 run: one line, the backup, and it works.
	backup := store + ".backup-wolfpkcs11-2.1-" + time.Now().Format("20060102")
	out := run(bin22, envDefault, "run", "-c", show)
	wantLine := backupMsg + backup + ". wolfPKCS11 2.2 rewrites it, so pqvolt/nvolt rc1 and older cannot use the token afterwards (to go back, restore that folder)."
	if n := strings.Count(out, backupMsg); n != 1 || !strings.Contains(out, wantLine+"\n") {
		t.Fatalf("first 2.2 run: want exactly the line\n%s\ngot (%d backup lines):\n%s", wantLine, n, out)
	}
	if !strings.Contains(out, "got:one:two:") {
		t.Fatalf("first 2.2 run did not see the secrets:\n%s", out)
	}
	if got := readTree(t, backup); !sameTree(snapshot, got) {
		t.Fatalf("backup %s differs from the 2.1 store as it was before the 2.2 run", backup)
	}
	logTreeDiff(t, snapshot, readTree(t, store))

	// Once: no second backup or line; the token keeps working under 2.2.
	if out := run(bin22, envDefault, "push", "-k", "MIG_C=three"); strings.Contains(out, backupMsg) {
		t.Fatalf("second 2.2 command backed up again:\n%s", out)
	}
	if out := run(bin22, envDefault, "run", "-c", show); !strings.Contains(out, "got:one:two:three") || strings.Contains(out, backupMsg) {
		t.Fatalf("2.2 run after the push:\n%s", out)
	}
	if m, _ := filepath.Glob(store + ".backup-wolfpkcs11-*"); len(m) != 1 {
		t.Fatalf("backups: %v", m)
	}

	// 3. The backup folder still works with the 2.1 build (opened in a copy
	// so the backup itself stays pristine): it unseals the PQ seed and
	// decrypts, including the secret pushed by the 2.2 build.
	restored := filepath.Join(tmp, "restored-pkcs11")
	copyTree(t, backup, restored)
	envRestored := append(append([]string{}, baseEnv...), "WOLFPKCS11_TOKEN_PATH="+restored)
	if out := run(bin21, envRestored, "run", "-c", show); !strings.Contains(out, "got:one:two:three") {
		t.Fatalf("2.1 build on the backup:\n%s", out)
	}

	// 4. And the 2.1 build can no longer use the rewritten store: the reason
	// the backup exists.
	if out, err := exe(bin21, envDefault, "run", "-c", show); err == nil && strings.Contains(out, "got:one:two:three") {
		t.Fatal("the 2.1 build still decrypts with the store the 2.2 build rewrote; the one-way claim is wrong")
	}
}

// buildEmbedding builds ./cmd/nvolt with -tags "pkcs11 tpm_embed" into out,
// embedding module (or the tree's internal/pkcs11/dist/module.bin when empty).
// The embed path is fixed, so module.bin is swapped for the build and restored.
func buildEmbedding(t *testing.T, root, module, out string) {
	t.Helper()
	dist := filepath.Join(root, "internal", "pkcs11", "dist", "module.bin")
	if module != "" {
		orig, err := os.ReadFile(dist)
		if err != nil {
			t.Fatal(err)
		}
		mod, err := os.ReadFile(module)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dist, mod, 0o755); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := os.WriteFile(dist, orig, 0o755); err != nil {
				t.Fatalf("restore %s: %v", dist, err)
			}
		}()
	}
	// swtpm_e2e: the rotation-failure test hook (testhook_inject_on.go).
	cmd := exec.Command("go", "build", "-tags", "pkcs11 tpm_embed swtpm_e2e", "-o", out, "./cmd/nvolt")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build (%s): %v\n%s", out, err, b)
	}
}

func readTree(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	files := map[string][]byte{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		if rel == ".pqvolt-token-format" {
			return nil
		}
		b, err := os.ReadFile(p)
		files[rel] = b
		return err
	})
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	return files
}

func sameTree(a, b map[string][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || !bytes.Equal(v, w) {
			return false
		}
	}
	return true
}

func copyTree(t *testing.T, src, dst string) {
	t.Helper()
	for rel, b := range readTree(t, src) {
		p := filepath.Join(dst, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// logTreeDiff logs which store files the 2.2 run changed (sizes before/after).
func logTreeDiff(t *testing.T, before, after map[string][]byte) {
	t.Helper()
	changed := 0
	for k, v := range after {
		w, ok := before[k]
		switch {
		case !ok:
			t.Logf("store: %s new (%d bytes)", k, len(v))
		case !bytes.Equal(v, w):
			t.Logf("store: %s rewritten (%d -> %d bytes)", k, len(w), len(v))
		default:
			continue
		}
		changed++
	}
	for k := range before {
		if _, ok := after[k]; !ok {
			t.Logf("store: %s removed", k)
			changed++
		}
	}
	t.Logf("store: %d of %d files changed by the first 2.2 run", changed, len(before))
}
