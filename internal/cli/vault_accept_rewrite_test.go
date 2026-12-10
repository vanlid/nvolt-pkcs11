package cli

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/iluxav/nvolt/internal/git"
	"github.com/iluxav/nvolt/internal/vault"
)

func TestVaultAcceptRewriteOrgVault(t *testing.T) {
	f, bare := newOrgUpgradeFixture(t)
	chdirProject(t, "app")
	if out, err := captureStdout(func() error { return runSync(false, "prod", false) }); err != nil {
		t.Fatalf("sync: %v\n%s", err, out)
	}
	other := filepath.Join(t.TempDir(), "other")
	gitRun(t, filepath.Dir(other), "clone", bare, other)
	gitRun(t, other, "commit", "--amend", "-m", "rewritten")
	gitRun(t, other, "push", "--force", "origin", "HEAD")

	if _, err := captureStdout(func() error { return runSync(false, "prod", false) }); !errors.Is(err, git.ErrHistoryRewritten) {
		t.Fatalf("want ErrHistoryRewritten, got %v", err)
	}
	if out, err := captureStdout(func() error { return runVaultAcceptRewrite(true) }); err != nil {
		t.Fatalf("accept: %v\n%s", err, out)
	}
	if gitRun(t, f.vaultPath, "rev-parse", "HEAD") != gitRun(t, bare, "rev-parse", "HEAD") {
		t.Fatal("not following the remote")
	}
	if out, err := captureStdout(func() error { return runSync(false, "prod", false) }); err != nil {
		t.Fatalf("sync after accept: %v\n%s", err, out)
	}
}

// The refusal can come from any org vault (machine upgrade pulls all of them,
// also from a project dir with its own .nvolt): accept-rewrite looks at every
// org vault under ~/.nvolt/orgs, not only the first one, and not at the cwd's
// project vault.
func TestVaultAcceptRewriteFindsTheRewrittenOrgVault(t *testing.T) {
	f, bare := newOrgUpgradeFixture(t)
	// another org vault, sorted before acme/vault, not rewritten
	hp, _ := vault.GetHomePaths()
	otherBare := filepath.Join(t.TempDir(), "first.git")
	gitRun(t, filepath.Dir(otherBare), "init", "--bare", otherBare)
	first := filepath.Join(hp.Orgs, "aaa", "first")
	if err := os.MkdirAll(filepath.Dir(first), 0o755); err != nil {
		t.Fatal(err)
	}
	gitRun(t, filepath.Dir(first), "clone", otherBare, first)
	if err := os.MkdirAll(filepath.Join(first, vault.MachinesDir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(first, vault.MachinesDir, "x.json"), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitRun(t, first, "add", "-A")
	gitRun(t, first, "commit", "-m", "seed")
	gitRun(t, first, "push", "origin", "HEAD")
	if err := git.SafePull(f.vaultPath); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "other")
	gitRun(t, filepath.Dir(other), "clone", bare, other)
	gitRun(t, other, "commit", "--amend", "-m", "rewritten")
	gitRun(t, other, "push", "--force", "origin", "HEAD")
	if err := git.SafePull(f.vaultPath); !errors.Is(err, git.ErrHistoryRewritten) {
		t.Fatalf("want ErrHistoryRewritten, got %v", err)
	}
	// run from a project dir with its own (local) vault
	chdirProject(t, "app")
	if err := vault.InitializeVaultDirectory(filepath.Join(".", vault.NvoltDir)); err != nil {
		t.Fatal(err)
	}
	if out, err := captureStdout(func() error { return runVaultAcceptRewrite(true) }); err != nil {
		t.Fatalf("accept: %v\n%s", err, out)
	}
	if gitRun(t, f.vaultPath, "rev-parse", "HEAD") != gitRun(t, bare, "rev-parse", "HEAD") {
		t.Fatal("acme/vault not following the remote")
	}
	if err := git.SafePull(f.vaultPath); err != nil {
		t.Fatalf("pull after accept: %v", err)
	}
}
