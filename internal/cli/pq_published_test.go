package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/vault"
)

// Plan B fix wave I3.

// --- I3: refuse writing in a vault that lacks this machine's pq key ---

func TestWritersRefuseVaultWithoutOwnPQ(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	if out, err := upgrade(t, "software", false); err != nil {
		t.Fatalf("upgrade: %v\n%s", err, out)
	}
	// A second project vault elsewhere that still lists self without pq.
	b := &upgradeFixture{self: f.self}
	dir := t.TempDir()
	t.Chdir(dir)
	b.vaultPath = filepath.Join(dir, ".nvolt")
	if err := vault.InitializeVaultDirectory(b.vaultPath); err != nil {
		t.Fatal(err)
	}
	populateVault(t, b, "")
	before := snapshot(t, b.vaultPath)

	cmds := map[string]func() error{
		"push":   func() error { return runPush("", "prod", "", []string{"NEW=1"}, false) },
		"grant":  func() error { return runMachineGrant(b.other.ID, "staging", "") },
		"sync":   func() error { return runSync(false, "prod", false) },
		"rotate": func() error { return runRotate("", "prod", false) },
	}
	for name, run := range cmds {
		_, err := withStdin(t, "y\n", run)
		if err == nil || !strings.Contains(err.Error(), "pqvolt machine upgrade") {
			t.Errorf("%s: want a refusal naming `pqvolt machine upgrade`, got %v", name, err)
		}
		assertUnchanged(t, name, before, snapshot(t, b.vaultPath))
	}

	// After upgrading here, push works and writes v2.
	if out, err := upgrade(t, "auto", false); err != nil {
		t.Fatalf("upgrade in second vault: %v\n%s", err, out)
	}
	if out, err := captureStdout(cmds["push"]); err != nil {
		t.Fatalf("push after upgrade: %v\n%s", err, out)
	}
	if v := wrapVersionOf(t, b.paths.GetWrappedKeyPath("prod", f.self.ID)); v != 2 {
		t.Fatalf("own wrap version %d after push, want 2", v)
	}
}

// rc2 item 25 F: checkOwnPQPublished no longer passes when the vault's
// machines cannot be listed or this machine's entry cannot be parsed.
func TestCheckOwnPQPublishedFailsClosed(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	if out, err := upgrade(t, "software", false); err != nil {
		t.Fatalf("upgrade: %v\n%s", err, out)
	}
	if err := checkOwnPQPublished(f.paths); err != nil {
		t.Fatalf("published pq refused: %v", err)
	}
	entry := f.paths.GetMachineInfoPath(f.self.ID)
	good, err := os.ReadFile(entry)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(entry, []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkOwnPQPublished(f.paths); err == nil || !strings.Contains(err.Error(), "cannot be read or parsed") {
		t.Fatalf("unparsable own entry: %v", err)
	}
	if err := os.WriteFile(entry, good, 0o644); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(f.paths.Machines, 0o000); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(f.paths.Machines, 0o755)
		if os.Getuid() != 0 {
			if err := checkOwnPQPublished(f.paths); err == nil || !strings.Contains(err.Error(), "cannot check") {
				t.Fatalf("unreadable machines dir: %v", err)
			}
		}
	}
}
