package cli

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/iluxav/nvolt/internal/vault"
)

// Review rc1 M8/M9: a vault whose work tree holds a symbolic link (here a
// wrapped_keys/<env> link to another directory, as left by a refused pull of
// an older pqvolt or committed in a project vault) is refused by commands
// before they read or write it: nothing is written through the link.
func TestCommandsRefuseLinkedVault(t *testing.T) {
	f, _ := newOrgUpgradeFixture(t)
	outside := t.TempDir()
	link := filepath.Join(f.vaultPath, "app", vault.WrappedKeysDir, "staging")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	if _, err := pullApp(t, "app"); !errors.Is(err, vault.ErrLink) {
		t.Fatalf("pull: %v", err)
	}
	if err := runPush("", "staging", "app", []string{"A=1"}, false); !errors.Is(err, vault.ErrLink) {
		t.Fatalf("push: %v", err)
	}
	if _, err := findVaultPath(); !errors.Is(err, vault.ErrLink) {
		t.Fatalf("findVaultPath: %v", err)
	}
	if _, err := candidateVaults(); !errors.Is(err, vault.ErrLink) {
		t.Fatalf("candidateVaults: %v", err)
	}
	if es, _ := os.ReadDir(outside); len(es) != 0 {
		t.Fatalf("written through the link: %v", es)
	}
}

func TestProjectVaultLinkRefused(t *testing.T) {
	newMachineInFixture(t)
	repo := t.TempDir()
	t.Chdir(repo)
	nv := filepath.Join(repo, vault.NvoltDir, vault.NvoltDir)
	if err := os.MkdirAll(filepath.Join(nv, vault.MachinesDir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(nv, vault.SecretsDir)); err != nil {
		t.Fatal(err)
	}
	if _, err := findVaultPath(); !errors.Is(err, vault.ErrLink) {
		t.Fatalf("findVaultPath: %v", err)
	}
	if _, err := resolveProjects(nil); !errors.Is(err, vault.ErrLink) {
		t.Fatalf("resolveProjects: %v", err)
	}
}
