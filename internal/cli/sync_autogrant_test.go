package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/iluxav/nvolt/internal/vault"
)

// rc2 item 25 E: a failed `sync --auto-grant` in an org vault removes the
// NEW (untracked) wraps it created for machines that had no access, not only
// the changes to tracked files.

func syncAutoGrantFixture(t *testing.T) (*upgradeFixture, string) {
	t.Helper()
	f, bare := newOrgUpgradeFixture(t)
	addTestMachine(t, f, "newbie-1") // registered, no access anywhere
	commitAll(t, f, "add newbie-1")
	chdirProject(t, "app")
	return f, bare
}

func requireSyncRolledBack(t *testing.T, f *upgradeFixture, head string, before map[string]string) {
	t.Helper()
	if vault.FileExists(f.paths.GetWrappedKeyPath("prod", "newbie-1")) {
		t.Fatal("new auto-granted wrap left behind")
	}
	if got := gitRun(t, f.vaultPath, "rev-parse", "HEAD"); got != head {
		t.Fatalf("local commit not rolled back: %s, want %s", got, head)
	}
	if st := gitRun(t, f.vaultPath, "status", "--porcelain", "--untracked-files=all"); st != "" {
		t.Fatalf("work tree not restored:\n%s", st)
	}
	assertUnchanged(t, "rolled-back sync --auto-grant", before, snapshot(t, f.vaultPath))
}

func TestSyncAutoGrantPushRejectedRemovesNewWraps(t *testing.T) {
	for _, rotate := range []bool{false, true} {
		f, bare := syncAutoGrantFixture(t)
		head := gitRun(t, f.vaultPath, "rev-parse", "HEAD")
		before := snapshot(t, f.vaultPath)
		if err := os.WriteFile(filepath.Join(bare, "hooks", "pre-receive"), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if out, err := captureStdout(func() error { return runSync(rotate, "prod", true) }); err == nil {
			t.Fatalf("rotate=%v: want an error when the push is rejected\n%s", rotate, out)
		}
		requireSyncRolledBack(t, f, head, before)
	}
}

// `git add` fails inside CommitAndPush: nothing was staged, so only the
// checkpoint's untracked-file cleanup removes the new wrap.
func TestSyncAutoGrantAddFailureRemovesNewWraps(t *testing.T) {
	f, _ := syncAutoGrantFixture(t)
	head := gitRun(t, f.vaultPath, "rev-parse", "HEAD")
	before := snapshot(t, f.vaultPath)
	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	wrapper := "#!/bin/sh\nif [ \"$1\" = \"-C\" ] && [ \"$3\" = \"add\" ]; then echo 'add refused' >&2; exit 1; fi\nexec '" + realGit + "' \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte(wrapper), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	if out, err := captureStdout(func() error { return runSync(false, "prod", true) }); err == nil {
		t.Fatalf("want an error when git add fails\n%s", out)
	}
	requireSyncRolledBack(t, f, head, before)
}

// Control: a successful sync --auto-grant does write and push that wrap.
func TestSyncAutoGrantGrantsNewMachine(t *testing.T) {
	f, bare := syncAutoGrantFixture(t)
	if out, err := captureStdout(func() error { return runSync(false, "prod", true) }); err != nil {
		t.Fatalf("sync --auto-grant: %v\n%s", err, out)
	}
	if !vault.FileExists(f.paths.GetWrappedKeyPath("prod", "newbie-1")) {
		t.Fatal("auto-grant wrote no wrap")
	}
	if gitRun(t, bare, "rev-parse", "HEAD") != gitRun(t, f.vaultPath, "rev-parse", "HEAD") {
		t.Fatal("sync commit not pushed")
	}
}
