package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/git"
	"github.com/iluxav/nvolt/internal/vault"
)

// rc2 push race / half-state (PC finding 5, Mac 10.M2 findings): another
// machine pushes to the org vault while a command is pushing. Every vault
// write goes through git.CommitAndPush, so each command gets the same
// treatment: a race is retried (pull --rebase, push again), and when it
// keeps failing the clone is put back exactly (no local commit, clean
// tree, next pull works).

// raceOrgVault installs a pre-push hook in the org vault clone that, on its
// first n pushes, lets a second clone of the remote push a commit first
// (an unrelated file, other.txt): the remote ref moves under the push,
// which fails like GitHub's "cannot lock ref" / "fetch first".
func raceOrgVault(t *testing.T, vaultPath, bare string, n int) {
	t.Helper()
	other := filepath.Join(t.TempDir(), "other")
	gitRun(t, filepath.Dir(other), "clone", "-q", bare, other)
	counter := filepath.Join(t.TempDir(), "count")
	hook := fmt.Sprintf(`#!/bin/sh
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE
c=$(cat %[1]q 2>/dev/null || echo 0)
[ "$c" -ge %[2]d ] && exit 0
echo $((c+1)) > %[1]q
cd %[3]q && git pull -q --rebase && echo "$c" >> other.txt && git add other.txt && git commit -qm "other machine $c" && git push -q origin HEAD
`, counter, n, other)
	if err := os.WriteFile(filepath.Join(vaultPath, ".git", "hooks", "pre-push"), []byte(hook), 0o755); err != nil {
		t.Fatal(err)
	}
}

func assertOrgPushed(t *testing.T, vaultPath, bare string) {
	t.Helper()
	if st := gitRun(t, vaultPath, "status", "--porcelain"); st != "" {
		t.Fatalf("vault not clean:\n%s", st)
	}
	if gitRun(t, vaultPath, "rev-parse", "HEAD") != gitRun(t, bare, "rev-parse", "HEAD") {
		t.Fatal("local HEAD is not the remote's (commit not pushed, or behind)")
	}
	if !strings.Contains(gitRun(t, bare, "ls-tree", "--name-only", "HEAD"), "other.txt") {
		t.Fatal("the other machine's commit is not on the remote")
	}
}

func assertOrgRolledBack(t *testing.T, vaultPath, head string) {
	t.Helper()
	if got := gitRun(t, vaultPath, "rev-parse", "HEAD"); got != head {
		t.Fatalf("local commit left behind (ahead): HEAD %s, want %s", got, head)
	}
	if st := gitRun(t, vaultPath, "status", "--porcelain"); st != "" {
		t.Fatalf("vault work tree not restored:\n%s", st)
	}
	if err := git.SafePull(vaultPath); err != nil {
		t.Fatalf("next command's pull blocked: %v", err)
	}
}

// orgRaceCmds are the vault-writing commands of the findings, each run on a
// fresh org fixture.
var orgRaceCmds = []struct {
	name string
	prep func(t *testing.T, f *upgradeFixture, bare string)
	run  func(t *testing.T, f *upgradeFixture) (string, error)
}{
	{"machine upgrade", nil, func(t *testing.T, f *upgradeFixture) (string, error) { return upgrade(t, "auto", false) }},
	{"machine grant", func(t *testing.T, f *upgradeFixture, bare string) {
		// other has no prod wrap yet
		gitRun(t, f.vaultPath, "rm", "-q", "app/wrapped_keys/prod/"+f.other.ID+".json")
		gitRun(t, f.vaultPath, "commit", "-qm", "ungrant other")
		gitRun(t, f.vaultPath, "push", "-q", "origin", "HEAD")
	}, func(t *testing.T, f *upgradeFixture) (string, error) {
		chdirProject(t, "app")
		return withStdin(t, "y\n", func() error { return runMachineGrant(f.other.ID, "prod", "") })
	}},
	{"machine rm", nil, func(t *testing.T, f *upgradeFixture) (string, error) {
		return withStdin(t, "yes\n", func() error { return runMachineRm([]string{f.other.ID}, false) })
	}},
	{"rotate", nil, func(t *testing.T, f *upgradeFixture) (string, error) {
		chdirProject(t, "app")
		return captureStdout(func() error { return runRotate("", "prod", false) })
	}},
	{"machine add", nil, func(t *testing.T, f *upgradeFixture) (string, error) {
		return captureStdout(func() error { return runMachineAdd("ci", machineAddSource{}) })
	}},
	{"join", func(t *testing.T, f *upgradeFixture, bare string) {
		// the vault does not know this machine yet; its clone exists
		gitRun(t, f.vaultPath, "rm", "-q", "machines/"+f.self.ID+".json")
		gitRun(t, f.vaultPath, "commit", "-qm", "forget self")
		gitRun(t, f.vaultPath, "push", "-q", "origin", "HEAD")
	}, func(t *testing.T, f *upgradeFixture) (string, error) {
		return captureStdout(func() error { return runInit("acme/vault", nil, initOpts{}) })
	}},
}

// Success lines that must not appear when the push finally fails, and what
// the error must say (nothing changed).
var raceSuccessLines = map[string][]string{
	"machine grant": {"Access granted", "can now decrypt"},
	"machine rm":    {"Removed "},
	"machine add":   {"Machine added successfully", "Registered "},
	"rotate":        {"re-encrypted"},
	"join":          {"Machine added to vault"},
}

var raceErrWords = map[string]string{
	"machine grant": "nothing was granted",
	"machine add":   "no machine was added",
	"machine rm":    "nothing removed",
}

// One concurrent push: the command retries and succeeds.
func TestOrgPushRaceRetried(t *testing.T) {
	for _, c := range orgRaceCmds {
		t.Run(c.name, func(t *testing.T) {
			f, bare := newOrgUpgradeFixture(t)
			if c.prep != nil {
				c.prep(t, f, bare)
			}
			raceOrgVault(t, f.vaultPath, bare, 1)
			if out, err := c.run(t, f); err != nil {
				t.Fatalf("%s: %v\n%s", c.name, err, out)
			}
			assertOrgPushed(t, f.vaultPath, bare)
		})
	}
}

// Other machines keep pushing: the command fails after its retries and the
// clone is exactly as before (finding A: no dirty file; finding B: no
// "ahead 1", so a re-run starts over).
func TestOrgPushRaceExhaustedRollsBack(t *testing.T) {
	for _, c := range orgRaceCmds {
		t.Run(c.name, func(t *testing.T) {
			f, bare := newOrgUpgradeFixture(t)
			if c.prep != nil {
				c.prep(t, f, bare)
			}
			raceOrgVault(t, f.vaultPath, bare, 1000)
			head := gitRun(t, f.vaultPath, "rev-parse", "HEAD")
			out, err := c.run(t, f)
			if err == nil {
				t.Fatalf("%s: want an error when every push races", c.name)
			}
			// A success line before the error is misleading: the result is
			// only reported once the commit and push worked.
			for _, bad := range raceSuccessLines[c.name] {
				if strings.Contains(out, bad) {
					t.Fatalf("%s printed %q although the push failed:\n%s", c.name, bad, out)
				}
			}
			if want := raceErrWords[c.name]; want != "" && !strings.Contains(err.Error(), want) {
				t.Fatalf("%s: error %q does not say %q", c.name, err, want)
			}
			assertOrgRolledBack(t, f.vaultPath, head)
		})
	}
}

// Finding B (join): a re-run after the failed join registers and pushes
// (rolled back, so not "already registered"); and a clone left with an
// unpushed registration commit by an older pqvolt gets it pushed.
func TestJoinPushesUnpushedRegistration(t *testing.T) {
	f, bare := newOrgUpgradeFixture(t)
	gitRun(t, f.vaultPath, "rm", "-q", "machines/"+f.self.ID+".json")
	gitRun(t, f.vaultPath, "commit", "-qm", "forget self")
	gitRun(t, f.vaultPath, "push", "-q", "origin", "HEAD")
	// older pqvolt's half-state: registration committed, push failed
	if err := vault.AddMachineToVault(vault.GetVaultPaths(f.vaultPath, ""), f.self); err != nil {
		t.Fatal(err)
	}
	gitRun(t, f.vaultPath, "add", "machines")
	gitRun(t, f.vaultPath, "commit", "-qm", "Add machine (push failed)")
	out, err := captureStdout(func() error { return runInit("acme/vault", nil, initOpts{}) })
	if err != nil {
		t.Fatalf("join: %v\n%s", err, out)
	}
	if !strings.Contains(gitRun(t, bare, "ls-tree", "--name-only", "HEAD", "machines/"), f.self.ID) {
		t.Fatalf("re-run of join did not push the registration:\n%s", out)
	}
	if st := gitRun(t, f.vaultPath, "status", "--porcelain"); st != "" {
		t.Fatalf("vault not clean:\n%s", st)
	}
}

// Finding A exactly (Windows, Git for Windows' core.autocrlf=true): the
// clone checks out CRLF, this machine's file was written (and committed)
// by pqvolt as LF, an upgrade's push keeps racing. Before the fix the
// rollback rewrote the saved LF bytes over git's CRLF checkout, and git
// status listed the file as modified forever ("cannot pull: you have
// uncommitted changes").
func TestUpgradeRaceRollbackAutocrlfClone(t *testing.T) {
	f, bare := newOrgUpgradeFixture(t)
	gitRun(t, f.vaultPath, "config", "core.autocrlf", "true")
	// re-check out everything with CRLF
	if err := os.RemoveAll(filepath.Join(f.vaultPath, "machines")); err != nil {
		t.Fatal(err)
	}
	gitRun(t, f.vaultPath, "checkout", "--", ".")
	other := filepath.Join(f.vaultPath, "machines", f.other.ID+".json")
	if b, _ := os.ReadFile(other); !strings.Contains(string(b), "\r\n") {
		t.Skip("git did not check out CRLF with core.autocrlf=true")
	}
	// own file: LF, as pqvolt wrote and committed it
	own := filepath.Join(f.vaultPath, "machines", f.self.ID+".json")
	b, _ := os.ReadFile(own)
	if err := os.WriteFile(own, []byte(strings.ReplaceAll(string(b), "\r\n", "\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	gitRun(t, f.vaultPath, "add", "machines")
	if st := gitRun(t, f.vaultPath, "status", "--porcelain"); st != "" {
		t.Fatalf("setup not clean:\n%s", st)
	}

	raceOrgVault(t, f.vaultPath, bare, 1000)
	head := gitRun(t, f.vaultPath, "rev-parse", "HEAD")
	if _, err := upgrade(t, "auto", false); err == nil {
		t.Fatal("want an error when every push races")
	}
	assertOrgRolledBack(t, f.vaultPath, head)
}

// Finding C: machine list pulls first; offline it still lists (local copy)
// with a note.
func TestMachineListPullsBestEffort(t *testing.T) {
	f, bare := newOrgUpgradeFixture(t)
	other := filepath.Join(t.TempDir(), "other")
	gitRun(t, filepath.Dir(other), "clone", "-q", bare, other)
	src, rerr := os.ReadFile(filepath.Join(other, "machines", f.other.ID+".json"))
	if rerr != nil {
		t.Fatal(rerr)
	}
	newbox := strings.ReplaceAll(string(src), f.other.ID, "newbox-abc")
	if err := os.WriteFile(filepath.Join(other, "machines", "newbox-abc.json"), []byte(newbox), 0o644); err != nil {
		t.Fatal(err)
	}
	gitRun(t, other, "add", "-A")
	gitRun(t, other, "commit", "-qm", "add newbox")
	gitRun(t, other, "push", "-q", "origin", "HEAD")

	out, err := captureStdout(runMachineList)
	if err != nil {
		t.Fatalf("machine list: %v\n%s", err, out)
	}
	if !strings.Contains(out, "newbox-abc") {
		t.Fatalf("machine list did not pull:\n%s", out)
	}

	gitRun(t, f.vaultPath, "remote", "set-url", "origin", filepath.Join(t.TempDir(), "gone.git"))
	out, err = captureStdout(runMachineList)
	if err != nil {
		t.Fatalf("offline machine list must still list: %v\n%s", err, out)
	}
	if !strings.Contains(out, "newbox-abc") || !strings.Contains(out, "local copy") {
		t.Fatalf("offline list: want the local machines and a note:\n%s", out)
	}
}
