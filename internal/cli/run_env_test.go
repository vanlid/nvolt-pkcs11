package cli

import (
	"os/exec"
	"runtime"
	"strings"
	"testing"
)

// The credentials pqvolt itself consumes (SSH key passphrase, PKCS#11 PIN,
// with their PQVOLT_ aliases) never reach the command `run` starts; vault
// secrets and the rest of the environment do.
func TestRunChildEnvScrubsCredentials(t *testing.T) {
	base := []string{
		"PATH=/usr/bin", "HOME=/h",
		"NVOLT_SSH_KEY_PASSPHRASE=pw", "PQVOLT_SSH_KEY_PASSPHRASE=pw",
		"NVOLT_PKCS11_PIN=1234", "PQVOLT_PKCS11_PIN=1234",
		"NVOLT_PKCS11_NEW_PIN=5678", "pqvolt_pkcs11_new_pin=5678",
		"NVOLT_GITHUB_TOKEN=ghp_x", "PQVOLT_GITHUB_TOKEN=ghp_x",
	}
	env := childEnv(base, map[string]string{"FOO": "bar"})
	got := strings.Join(env, "\n")
	for _, n := range scrubbedChildEnv {
		if strings.Contains(strings.ToUpper(got), n+"=") {
			t.Fatalf("%s reaches the child:\n%s", n, got)
		}
	}
	for _, want := range []string{"PATH=/usr/bin", "HOME=/h", "FOO=bar"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %s:\n%s", want, got)
		}
	}
	if runtime.GOOS == "windows" {
		return
	}
	// And a real child process started with that environment sees nothing.
	cmd := exec.Command("sh", "-c", `printf '%s|%s|%s|%s|%s' "$NVOLT_SSH_KEY_PASSPHRASE" "$PQVOLT_SSH_KEY_PASSPHRASE" "$NVOLT_PKCS11_PIN" "$PQVOLT_PKCS11_PIN" "$FOO"`)
	cmd.Env = env
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "||||bar" {
		t.Fatalf("child sees %q", out)
	}
}
