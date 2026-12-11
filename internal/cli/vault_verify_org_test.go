package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// rc2 item 25 F: `vault verify` in an org vault checks every project (it
// looked for secrets/ at the repo root, failed the structure check and
// checked no environment).
func TestVaultVerifyOrgVault(t *testing.T) {
	f, _ := newOrgUpgradeFixture(t)
	chdirProject(t, "app")
	out, err := captureStdout(func() error { return runVaultVerify(false, false) })
	if err != nil {
		t.Fatalf("verify: %v\n%s", err, out)
	}
	for _, want := range []string{"Vault structure is valid", "Can access 'app/default'", "Can access 'app/prod'"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q:\n%s", want, out)
		}
	}
	// An orphaned wrap inside the project is found.
	stray := filepath.Join(f.vaultPath, "app", "wrapped_keys", "prod", "ghost-1.json")
	if err := os.WriteFile(stray, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err = captureStdout(func() error { return runVaultVerify(false, false) })
	if err != nil {
		t.Fatalf("verify: %v\n%s", err, out)
	}
	if !strings.Contains(out, "Orphaned wrapped key found: app/prod/ghost-1.json") {
		t.Fatalf("orphan in project not reported:\n%s", out)
	}
}
