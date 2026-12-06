package git

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func run(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func write(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Rollback undoes tracked edits, staged files and new untracked files, and
// keeps files that were already untracked at the checkpoint.
func TestCheckpointRollbackRemovesNewUntrackedFiles(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	cfg := filepath.Join(t.TempDir(), "gitconfig")
	write(t, cfg, "[user]\n\tname = t\n\temail = t@example.invalid\n[commit]\n\tgpgsign = false\n")
	t.Setenv("GIT_CONFIG_GLOBAL", cfg)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")

	repo := t.TempDir()
	run(t, repo, "init", "-q")
	write(t, filepath.Join(repo, "app", "keyinfo.json"), "v1")
	run(t, repo, "add", "-A")
	run(t, repo, "commit", "-qm", "init")
	write(t, filepath.Join(repo, "old-untracked.txt"), "mine")

	cp, err := NewCheckpoint(repo)
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(repo, "app", "keyinfo.json"), "v2")
	write(t, filepath.Join(repo, "app", ".rotation-pending.json"), "{}")
	write(t, filepath.Join(repo, "machines", "new", "marker"), "m")
	write(t, filepath.Join(repo, "staged.txt"), "s")
	run(t, repo, "add", "staged.txt")

	if err := cp.Rollback(); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(repo, "app", "keyinfo.json")); string(b) != "v1" {
		t.Fatalf("tracked file not restored: %q", b)
	}
	for _, p := range []string{"app/.rotation-pending.json", "machines/new/marker", "staged.txt"} {
		if _, err := os.Stat(filepath.Join(repo, filepath.FromSlash(p))); !os.IsNotExist(err) {
			t.Errorf("%s survived the rollback", p)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(repo, "old-untracked.txt")); string(b) != "mine" {
		t.Errorf("pre-existing untracked file not kept")
	}
}
