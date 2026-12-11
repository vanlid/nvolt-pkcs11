package git

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// rc2 push race / half-state: a vault clone whose push is rejected because
// another machine pushed in between.

func out(t *testing.T, dir string, args ...string) string {
	t.Helper()
	b, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, b)
	}
	return strings.TrimSpace(string(b))
}

// raceFixture: a bare remote with one commit (machines/m1.json) and two
// clones, a (the one under test) and b (the other machine).
type raceFixture struct{ bare, a, b string }

func newRaceFixture(t *testing.T, autocrlfA bool) raceFixture {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	cfg := filepath.Join(t.TempDir(), "gitconfig")
	write(t, cfg, "[user]\n\tname = t\n\temail = t@example.invalid\n[commit]\n\tgpgsign = false\n[init]\n\tdefaultBranch = main\n[gc]\n\tauto = 0\n\tautoDetach = false\n[receive]\n\tautogc = false\n[maintenance]\n\tauto = false\n\tautoDetach = false\n")
	t.Setenv("GIT_CONFIG_GLOBAL", cfg)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	pushBackoffSaved := pushBackoff
	pushBackoff = func(int) time.Duration { return time.Millisecond }
	t.Cleanup(func() { pushBackoff = pushBackoffSaved; testHookBeforePush = nil })

	root := t.TempDir()
	f := raceFixture{bare: filepath.Join(root, "vault.git"), a: filepath.Join(root, "a"), b: filepath.Join(root, "b")}
	run(t, root, "init", "-q", "--bare", f.bare)
	seed := filepath.Join(root, "seed")
	run(t, root, "clone", "-q", f.bare, seed)
	write(t, filepath.Join(seed, "machines", "m1.json"), "{\n  \"id\": \"m1\",\n  \"v\": 1\n}\n")
	write(t, filepath.Join(seed, "app", "prod", "k"), "k1\n")
	run(t, seed, "add", "-A")
	run(t, seed, "commit", "-qm", "seed")
	run(t, seed, "push", "-q", "origin", "HEAD")
	if autocrlfA {
		run(t, root, "-c", "core.autocrlf=true", "clone", "-q", f.bare, f.a)
		run(t, f.a, "config", "core.autocrlf", "true")
	} else {
		run(t, root, "clone", "-q", f.bare, f.a)
	}
	run(t, root, "clone", "-q", f.bare, f.b)
	return f
}

// otherPush makes clone b commit file rel (content data) and push it.
func (f raceFixture) otherPush(t *testing.T, rel, data string) {
	t.Helper()
	run(t, f.b, "pull", "-q", "--rebase")
	write(t, filepath.Join(f.b, filepath.FromSlash(rel)), data)
	run(t, f.b, "add", "-A")
	run(t, f.b, "commit", "-qm", "other machine")
	run(t, f.b, "push", "-q", "origin", "HEAD")
}

// prePushRace installs a pre-push hook in clone a that, on its first n
// runs, lets b push first: the remote ref moves after a's push started, so
// the push fails with "failed to update ref" / "cannot lock ref" (the
// GitHub wording of finding B's rotate failure).
func (f raceFixture) prePushRace(t *testing.T, n int) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("uses a shell hook")
	}
	counter := filepath.Join(t.TempDir(), "count")
	hook := fmt.Sprintf(`#!/bin/sh
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE
c=$(cat %[1]q 2>/dev/null || echo 0)
[ "$c" -ge %[2]d ] && exit 0
echo $((c+1)) > %[1]q
cd %[3]q && git pull -q --rebase && echo "$c" >> other.txt && git add other.txt && git commit -qm "other $c" && git push -q origin HEAD
`, counter, n, f.b)
	if err := os.WriteFile(filepath.Join(f.a, ".git", "hooks", "pre-push"), []byte(hook), 0o755); err != nil {
		t.Fatal(err)
	}
}

func assertCleanAt(t *testing.T, repo, head string) {
	t.Helper()
	if got := out(t, repo, "rev-parse", "HEAD"); got != head {
		t.Errorf("HEAD %s, want %s (local commit left behind)", got, head)
	}
	if st := out(t, repo, "status", "--porcelain"); st != "" {
		t.Errorf("work tree not clean:\n%s", st)
	}
	if r, _ := rebaseInProgress(repo); r {
		t.Error("rebase left in progress")
	}
}

func assertPushed(t *testing.T, f raceFixture) {
	t.Helper()
	if st := out(t, f.a, "status", "--porcelain"); st != "" {
		t.Errorf("work tree not clean:\n%s", st)
	}
	if out(t, f.a, "rev-parse", "HEAD") != out(t, f.bare, "rev-parse", "HEAD") {
		t.Error("local HEAD is not the remote's (ahead/behind)")
	}
	if n, _ := HasUnpushedCommits(f.a); n {
		t.Error("unpushed commits left")
	}
}

// Finding A/B: "! [rejected] main -> main (fetch first)": b pushed between
// a's pull and a's push. Retried after pull --rebase.
func TestCommitAndPushRetriesFetchFirst(t *testing.T) {
	f := newRaceFixture(t, false)
	testHookBeforePush = func(attempt int) {
		if attempt == 1 {
			f.otherPush(t, "machines/m2.json", "{\n  \"id\": \"m2\"\n}\n")
		}
	}
	write(t, filepath.Join(f.a, "machines", "m1.json"), "{\n  \"id\": \"m1\",\n  \"v\": 2\n}\n")
	if err := CommitAndPush(f.a, "upgrade m1", "machines"); err != nil {
		t.Fatalf("CommitAndPush: %v", err)
	}
	assertPushed(t, f)
	if ls := out(t, f.bare, "ls-tree", "--name-only", "HEAD", "machines/"); !strings.Contains(ls, "m2.json") {
		t.Errorf("other machine's commit lost:\n%s", ls)
	}
}

// Finding B (rotate): "[remote rejected] main -> main (cannot lock ref ...)":
// the remote ref moved while the push ran. Retried.
func TestCommitAndPushRetriesRemoteRefLock(t *testing.T) {
	f := newRaceFixture(t, false)
	f.prePushRace(t, 2)
	write(t, filepath.Join(f.a, "app", "prod", "k"), "k2\n")
	if err := CommitAndPush(f.a, "rotate", "app"); err != nil {
		t.Fatalf("CommitAndPush: %v", err)
	}
	assertPushed(t, f)
	if got := out(t, f.bare, "rev-list", "--count", "HEAD"); got != "4" {
		t.Errorf("remote has %s commits, want 4 (seed, 2 others, ours)", got)
	}
}

// Every attempt races: give up after pushAttempts, drop the local commit,
// leave the tree clean (no "ahead 1").
func TestCommitAndPushGivesUpAndRollsBack(t *testing.T) {
	f := newRaceFixture(t, false)
	f.prePushRace(t, 100)
	head := out(t, f.a, "rev-parse", "HEAD")
	write(t, filepath.Join(f.a, "machines", "m1.json"), "{\n  \"id\": \"m1\",\n  \"v\": 2\n}\n")
	write(t, filepath.Join(f.a, "machines", "new.json"), "{}\n")
	err := CommitAndPush(f.a, "grant", "machines")
	if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("after %d attempts", pushAttempts)) {
		t.Fatalf("want a give-up error, got %v", err)
	}
	assertCleanAt(t, f.a, head)
	if _, err := os.Stat(filepath.Join(f.a, "machines", "new.json")); !os.IsNotExist(err) {
		t.Error("new file of the failed commit left behind")
	}
	if err := SafePull(f.a); err != nil {
		t.Fatalf("next pull blocked: %v", err)
	}
}

// Same file changed by both machines: a real conflict, not retried; the
// rebase is aborted and the local commit dropped.
func TestCommitAndPushConflictIsAFailure(t *testing.T) {
	f := newRaceFixture(t, false)
	head := out(t, f.a, "rev-parse", "HEAD")
	f.otherPush(t, "machines/m1.json", "{\n  \"id\": \"m1\",\n  \"v\": 9\n}\n")
	write(t, filepath.Join(f.a, "machines", "m1.json"), "{\n  \"id\": \"m1\",\n  \"v\": 2\n}\n")
	err := CommitAndPush(f.a, "upgrade m1", "machines")
	if !errors.Is(err, ErrRebaseConflict) {
		t.Fatalf("want ErrRebaseConflict, got %v", err)
	}
	assertCleanAt(t, f.a, head)
}

// A hook that declines is not a race: no retry, rolled back.
func TestCommitAndPushDeclinedNotRetried(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a shell hook")
	}
	f := newRaceFixture(t, false)
	count := filepath.Join(t.TempDir(), "n")
	write(t, filepath.Join(f.bare, "hooks", "pre-receive"), fmt.Sprintf("#!/bin/sh\necho x >> %q\nexit 1\n", count))
	if err := os.Chmod(filepath.Join(f.bare, "hooks", "pre-receive"), 0o755); err != nil {
		t.Fatal(err)
	}
	head := out(t, f.a, "rev-parse", "HEAD")
	write(t, filepath.Join(f.a, "machines", "m1.json"), "x\n")
	if err := CommitAndPush(f.a, "x", "machines"); err == nil {
		t.Fatal("want an error")
	}
	if b, _ := os.ReadFile(count); strings.Count(string(b), "x") != 1 {
		t.Errorf("declined push tried %d times, want 1", strings.Count(string(b), "x"))
	}
	assertCleanAt(t, f.a, head)
}

// Finding A (Windows): a core.autocrlf=true clone (Git for Windows default)
// whose push fails: the rollback must leave git's CRLF checkout, not
// pqvolt's LF bytes, so the next pull is not blocked.
func TestCommitAndPushRollbackKeepsCRLFCheckout(t *testing.T) {
	f := newRaceFixture(t, true)
	p := filepath.Join(f.a, "machines", "m1.json")
	if b, _ := os.ReadFile(p); !strings.Contains(string(b), "\r\n") {
		t.Skipf("git did not check out CRLF with core.autocrlf=true: %q", b)
	}
	f.prePushRace(t, 100)
	head := out(t, f.a, "rev-parse", "HEAD")
	write(t, p, "{\n  \"id\": \"m1\",\n  \"v\": 2\n}\n") // pqvolt writes LF
	if err := CommitAndPush(f.a, "upgrade", "machines"); err == nil {
		t.Fatal("want an error")
	}
	assertCleanAt(t, f.a, head)
	if err := SafePull(f.a); err != nil {
		t.Fatalf("next pull blocked: %v", err)
	}
}

// Finding A, clones already stuck (or made by an older pqvolt): a tracked
// file git checked out as CRLF and rewritten with the same content as LF.
// git status says " M", git diff says nothing; SafePull heals it instead of
// refusing forever. A real change is still refused.
func TestSafePullHealsEOLOnlyChange(t *testing.T) {
	f := newRaceFixture(t, true)
	p := filepath.Join(f.a, "machines", "m1.json")
	if b, _ := os.ReadFile(p); !strings.Contains(string(b), "\r\n") {
		t.Skipf("git did not check out CRLF with core.autocrlf=true: %q", b)
	}
	write(t, p, "{\n  \"id\": \"m1\",\n  \"v\": 1\n}\n")
	if st := out(t, f.a, "status", "--porcelain"); st == "" {
		t.Skip("this git does not report the EOL-only rewrite as modified")
	}
	f.otherPush(t, "machines/m2.json", "{}\n")
	if err := SafePull(f.a); err != nil {
		t.Fatalf("SafePull: %v", err)
	}
	if st := out(t, f.a, "status", "--porcelain"); st != "" {
		t.Errorf("not clean after heal:\n%s", st)
	}
	if _, err := os.Stat(filepath.Join(f.a, "machines", "m2.json")); err != nil {
		t.Error("pull did not happen")
	}

	write(t, p, "{\n  \"id\": \"m1\",\n  \"v\": 7\n}\n")
	if err := SafePull(f.a); err == nil || !strings.Contains(err.Error(), "uncommitted changes") {
		t.Fatalf("a real change must still block the pull, got %v", err)
	}
	if b, _ := os.ReadFile(p); !strings.Contains(string(b), "7") {
		t.Error("real change was discarded")
	}
}

// Clones pqvolt makes get core.autocrlf=false locally even when the user's
// (global/system) config says true; the global config is not touched.
func TestCloneSetsAutocrlfFalseLocally(t *testing.T) {
	f := newRaceFixture(t, false)
	cfg := os.Getenv("GIT_CONFIG_GLOBAL")
	run(t, f.a, "config", "--global", "core.autocrlf", "true")
	dst := filepath.Join(t.TempDir(), "c")
	if err := Clone(f.bare, dst); err != nil {
		t.Fatal(err)
	}
	if got := out(t, dst, "config", "--local", "core.autocrlf"); got != "false" {
		t.Errorf("clone core.autocrlf = %q, want false", got)
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "machines", "m1.json")); strings.Contains(string(b), "\r") {
		t.Error("clone checked out CRLF")
	}
	if b, _ := os.ReadFile(cfg); !strings.Contains(string(b), "autocrlf = true") {
		t.Errorf("global config changed:\n%s", b)
	}
}

func TestHasUnpushedCommits(t *testing.T) {
	f := newRaceFixture(t, false)
	if n, err := HasUnpushedCommits(f.a); err != nil || n {
		t.Fatalf("fresh clone: %v %v", n, err)
	}
	write(t, filepath.Join(f.a, "x"), "x")
	run(t, f.a, "add", "x")
	run(t, f.a, "commit", "-qm", "x")
	if n, err := HasUnpushedCommits(f.a); err != nil || !n {
		t.Fatalf("after local commit: %v %v", n, err)
	}
}
