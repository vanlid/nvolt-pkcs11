package cli

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/iluxav/nvolt/internal/git"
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
