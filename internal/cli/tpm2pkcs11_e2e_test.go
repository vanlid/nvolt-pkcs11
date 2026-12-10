//go:build linux && pkcs11

package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestTPM2PKCS11CLI (rc2 item 24 G): tpm2-pkcs11 as an alternative TPM
// module, on swtpm behind tpm2-abrmd (scripts/tpm2pkcs11-ci-tests.sh sets
// it up and NVOLT_TEST_TPM2PKCS11_MODULE / _PIN). Checks the protection
// level shown, an RSA machine key end to end, the item 24 E sealer path (no
// AES-GCM on this module) and that a wrong PIN is refused.
func TestTPM2PKCS11CLI(t *testing.T) {
	mod, pin := os.Getenv("NVOLT_TEST_TPM2PKCS11_MODULE"), os.Getenv("NVOLT_TEST_TPM2PKCS11_PIN")
	if mod == "" {
		t.Skip("set NVOLT_TEST_TPM2PKCS11_MODULE (scripts/tpm2pkcs11-test.sh)")
	}
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "pqvolt")
	build := exec.Command("go", "build", "-tags", "pkcs11", "-o", bin, "./cmd/nvolt")
	build.Dir = filepath.Join("..", "..")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	home, vaultDir := filepath.Join(tmp, "home"), filepath.Join(tmp, "project")
	for _, d := range []string{home, vaultDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	exe := func(pinEnv string, args ...string) (string, error) {
		t.Helper()
		cmd := exec.Command(bin, args...)
		cmd.Dir = vaultDir
		cmd.Env = append(os.Environ(), "HOME="+home, "NVOLT_CONFIG="+filepath.Join(home, ".nvolt"),
			"NVOLT_PKCS11_PIN="+pinEnv, "NO_COLOR=1")
		out, err := cmd.CombinedOutput()
		t.Logf("$ pqvolt %s\n%s", strings.Join(args, " "), out)
		return string(out), err
	}
	run := func(args ...string) string {
		t.Helper()
		out, err := exe(pin, args...)
		if err != nil {
			t.Fatalf("pqvolt %s: %v", strings.Join(args, " "), err)
		}
		return out
	}
	const level = "TPM-bound, PIN checked by TPM"
	if out := run("pkcs11", "list", "--pkcs11-module", mod); !strings.Contains(out, "nvolt-t2") || !strings.Contains(out, level) {
		t.Fatalf("pkcs11 list must show the token with %q:\n%s", level, out)
	}
	run("pkcs11", "generate", "--pkcs11-module", mod, "--token", "nvolt-t2", "--key-type", "rsa2048", "--id", "01", "--pkcs11-pin-mode", "env")
	uri := "pkcs11:token=nvolt-t2;id=%01;type=private"
	run("init", "--unsigned", "--pkcs11", "--pkcs11-module", mod, "--pkcs11-uri", uri, "--pkcs11-pin-mode", "env")
	run("push", "-k", "T2_FOO=tpm2pkcs11")
	if out := run("run", "-c", `printf 'got:%s\n' "$T2_FOO"`); !strings.Contains(out, "got:tpm2pkcs11") {
		t.Fatalf("run:\n%s", out)
	}
	if out := run("status"); !strings.Contains(out, level) {
		t.Fatalf("status must show %q:\n%s", level, out)
	}
	// No AES-GCM (and no ECDH) on tpm2-pkcs11: auto sealer has no option for
	// a PKCS#11 machine without a key file (item 24 E), it stays v1.
	if out, err := exe(pin, "machine", "upgrade"); err == nil || !strings.Contains(out, "stays v1") {
		t.Fatalf("machine upgrade on tpm2-pkcs11 should stay v1 with the item 24 E message: %v\n%s", err, out)
	}
	if out, err := exe("0000", "run", "-c", "true"); err == nil || !strings.Contains(out, "CKR_PIN_INCORRECT") {
		t.Fatalf("wrong PIN: %v\n%s", err, out)
	}
	if out := run("run", "-c", `printf 'got:%s\n' "$T2_FOO"`); !strings.Contains(out, "got:tpm2pkcs11") {
		t.Fatalf("run after a wrong PIN:\n%s", out)
	}
}
