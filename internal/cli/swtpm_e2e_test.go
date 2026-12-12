//go:build linux && (pkcs11 || tpm_static)

package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/hsmtest"
)

// TestSwtpmCLIEndToEnd builds the nvolt binary with this test's loader tags
// and drives a full local-vault round on the swtpm-backed TPM token, each step
// a separate process like a user's shell session: generate an RSA key on the
// TPM token (initializing the blank token), init --pkcs11 on it, join (reuse),
// push secrets, machine upgrade --sealer tpm (hybrid, seed sealed under a TPM
// AES key), push again, then run and pull must see the secrets. HOME and
// NVOLT_CONFIG are throwaway; the token store is the swtpm run's
// WOLFPKCS11_TOKEN_PATH. Run via scripts/swtpm-test.sh (NVOLT_TEST_SWTPM).
func TestSwtpmCLIEndToEnd(t *testing.T) {
	mod, pin := hsmtest.Swtpm(t)
	if testing.Short() {
		t.Skip("builds the binary; skipped in -short")
	}
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "nvolt")
	build := exec.Command("go", "build", "-tags", swtpmCLITags, "-o", bin, "./cmd/nvolt")
	build.Dir = filepath.Join("..", "..")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build -tags %q: %v\n%s", swtpmCLITags, err, out)
	}

	home := filepath.Join(tmp, "home")
	vaultDir := filepath.Join(tmp, "project")
	for _, d := range []string{home, vaultDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// pkcs11 generate only creates a key on an empty token (item 19 C), and
	// both loader passes share the harness's token store: use a fresh store
	// under a short path (wolfPKCS11 2.2's 64-byte limit).
	store, err := os.MkdirTemp("/tmp", "nvt-rsa")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(store) })
	env := append(os.Environ(),
		"WOLFPKCS11_TOKEN_PATH="+store,
		"HOME="+home,
		"NVOLT_CONFIG="+filepath.Join(home, ".nvolt"),
		"NVOLT_PKCS11_PIN="+pin,
		"NO_COLOR=1",
	)
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command(bin, args...)
		cmd.Dir = vaultDir
		cmd.Env = env
		cmd.Stdin = nil
		out, err := cmd.CombinedOutput()
		t.Logf("$ nvolt %s\n%s", strings.Join(args, " "), out)
		if err != nil {
			t.Fatalf("nvolt %s: %v", strings.Join(args, " "), err)
		}
		return string(out)
	}

	token := swtpmCLIToken(t, bin, env, vaultDir, mod)
	id := swtpmCLIKeyID
	uri := "pkcs11:token=" + token + ";id=%" + id + ";type=private"
	run("pkcs11", "generate", "--pkcs11-module", mod, "--token", token, "--label", "nvolt-e2e",
		"--id", id, "--bits", "2048", "--pkcs11-pin-mode", "env")
	enroll := []string{"--pkcs11", "--pkcs11-module", mod, "--pkcs11-uri", uri, "--pkcs11-pin-mode", "env"}
	run(append([]string{"init", "--unsigned"}, enroll...)...)
	run(append([]string{"join"}, enroll...)...)
	run("push", "-k", "SWTPM_FOO=bar", "-k", "SWTPM_BAZ=qux")
	run("machine", "upgrade", "--sealer", "tpm")
	run("push", "-k", "SWTPM_AFTER=upgraded")

	out := run("run", "-c", `printf 'got:%s:%s:%s\n' "$SWTPM_FOO" "$SWTPM_BAZ" "$SWTPM_AFTER"`)
	if !strings.Contains(out, "got:bar:qux:upgraded") {
		t.Fatalf("run did not see the secrets:\n%s", out)
	}
	out = run("pull")
	for _, want := range []string{"SWTPM_FOO", "bar", "SWTPM_AFTER", "upgraded"} {
		if !strings.Contains(out, want) {
			t.Fatalf("pull output lacks %q:\n%s", want, out)
		}
	}
}

// swtpmCLIToken reads the TPM token label from `nvolt pkcs11 list`
// (wolfPKCS11's slot label, "wolfPKCS11" for the 2.x TPM slot).
func swtpmCLIToken(t *testing.T, bin string, env []string, dir, mod string) string {
	t.Helper()
	cmd := exec.Command(bin, "pkcs11", "list", "--pkcs11-module", mod)
	cmd.Dir = dir
	cmd.Env = env
	out, _ := cmd.CombinedOutput()
	t.Logf("$ nvolt pkcs11 list --pkcs11-module %s\n%s", mod, out)
	if strings.Contains(string(out), "wolfPKCS11") {
		return "wolfPKCS11"
	}
	t.Fatalf("no wolfPKCS11 token in `pkcs11 list` output")
	return ""
}
