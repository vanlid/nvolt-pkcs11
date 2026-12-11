package cli

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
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

// S0 in project vaults (user ruling 2026-12-11): a project vault in a git repo
// whose default branch was rewritten and followed with plain git is refused by
// pull and push; accept-rewrite moves only the mark (HEAD and files stay).
func TestProjectVaultRewriteRefusedUntilAccepted(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("not verified on Windows yet; the rule itself is covered by internal/git there")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	gitCfg := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(gitCfg, []byte("[user]\n\tname = t\n\temail = t@example.invalid\n[commit]\n\tgpgsign = false\n[init]\n\tdefaultBranch = main\n[gc]\n\tauto = 0\n\tautoDetach = false\n[receive]\n\tautogc = false\n[maintenance]\n\tauto = false\n\tautoDetach = false\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", gitCfg)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")

	f := newLocalUpgradeFixture(t)
	if out, err := upgrade(t, "auto", false); err != nil {
		t.Fatalf("upgrade: %v\n%s", err, out)
	}
	repo := filepath.Dir(f.vaultPath)
	bare := filepath.Join(t.TempDir(), "app.git")
	gitRun(t, filepath.Dir(bare), "init", "--bare", bare)
	gitRun(t, repo, "init")
	gitRun(t, repo, "add", "-A")
	gitRun(t, repo, "commit", "-m", "app with vault")
	gitRun(t, repo, "remote", "add", "origin", bare)
	gitRun(t, repo, "push", "-u", "origin", "main")
	gitRun(t, repo, "fetch", "origin") // origin/main; no origin/HEAD (fallback)

	if out, err := captureStdout(func() error { return runPull("prod", nil, false) }); err != nil || !strings.Contains(out, "FOO='bar-prod'") {
		t.Fatalf("pull: %v\n%s", err, out)
	}

	other := filepath.Join(t.TempDir(), "other")
	gitRun(t, filepath.Dir(other), "clone", bare, other)
	gitRun(t, other, "commit", "--amend", "-m", "rewritten")
	gitRun(t, other, "push", "--force", "origin", "HEAD")
	gitRun(t, repo, "fetch", "origin")
	gitRun(t, repo, "reset", "--hard", "origin/main") // the user's git follows

	if _, err := captureStdout(func() error { return runPull("prod", nil, false) }); !errors.Is(err, git.ErrHistoryRewritten) {
		t.Fatalf("pull: want ErrHistoryRewritten, got %v", err)
	}
	if _, err := captureStdout(func() error { return runPush("", "prod", "", []string{"NEW=1"}, false) }); !errors.Is(err, git.ErrHistoryRewritten) {
		t.Fatalf("push: want ErrHistoryRewritten, got %v", err)
	}
	head := gitRun(t, repo, "rev-parse", "HEAD")
	out, err := captureStdout(func() error { return runVaultAcceptRewrite(true) })
	if err != nil || !strings.Contains(out, "app with vault") || !strings.Contains(out, "files stay as they are") {
		t.Fatalf("accept: %v\n%s", err, out)
	}
	if gitRun(t, repo, "rev-parse", "HEAD") != head {
		t.Fatal("accept-rewrite moved HEAD")
	}
	if out, err := captureStdout(func() error { return runPull("prod", nil, false) }); err != nil || !strings.Contains(out, "FOO='bar-prod'") {
		t.Fatalf("pull after accept: %v\n%s", err, out)
	}
}
