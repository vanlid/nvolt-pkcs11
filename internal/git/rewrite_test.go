package git

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const markRef = "refs/pqvolt/remote-seen/main"

func TestSafePullFastForwardMovesMark(t *testing.T) {
	f := newRaceFixture(t, false)
	f.otherPush(t, "app/prod/k2", "2\n")
	f.otherPush(t, "app/prod/k3", "3\n")
	if err := SafePull(f.a); err != nil {
		t.Fatal(err)
	}
	if out(t, f.a, "rev-parse", markRef) != out(t, f.bare, "rev-parse", "HEAD") {
		t.Fatal("mark not at remote head")
	}
}

func TestSafePullAcceptsMergeCommit(t *testing.T) {
	f := newRaceFixture(t, false)
	run(t, f.b, "checkout", "-q", "-b", "side")
	write(t, filepath.Join(f.b, "side"), "s\n")
	run(t, f.b, "add", "-A")
	run(t, f.b, "commit", "-qm", "side")
	run(t, f.b, "checkout", "-q", "main")
	write(t, filepath.Join(f.b, "main2"), "m\n")
	run(t, f.b, "add", "-A")
	run(t, f.b, "commit", "-qm", "main2")
	run(t, f.b, "merge", "-q", "--no-ff", "-m", "merge", "side")
	run(t, f.b, "push", "-q", "origin", "main")
	if err := SafePull(f.a); err != nil {
		t.Fatal(err)
	}
}

// amendSeed makes b rewrite the seed commit and force-push it.
func amendSeed(t *testing.T, f raceFixture) {
	t.Helper()
	run(t, f.b, "commit", "-q", "--amend", "-m", "rewritten")
	run(t, f.b, "push", "-q", "--force", "origin", "HEAD")
}

func TestSafePullRefusesForcePush(t *testing.T) {
	f := newRaceFixture(t, false)
	if err := SafePull(f.a); err != nil {
		t.Fatal(err)
	}
	before := out(t, f.a, "rev-parse", "HEAD")
	amendSeed(t, f)
	for i := 0; i < 2; i++ {
		err := SafePull(f.a)
		if !errors.Is(err, ErrHistoryRewritten) || !strings.HasPrefix(err.Error(), "history rewritten") {
			t.Fatalf("attempt %d: %v", i, err)
		}
		if out(t, f.a, "rev-parse", "HEAD") != before {
			t.Fatal("HEAD moved")
		}
	}
}

func TestSafePullRefusesRewind(t *testing.T) {
	f := newRaceFixture(t, false)
	f.otherPush(t, "app/prod/k2", "2\n")
	if err := SafePull(f.a); err != nil {
		t.Fatal(err)
	}
	run(t, f.b, "reset", "-q", "--hard", "HEAD~1")
	run(t, f.b, "push", "-q", "--force", "origin", "HEAD")
	if err := SafePull(f.a); !errors.Is(err, ErrHistoryRewritten) {
		t.Fatalf("got %v", err)
	}
}

func TestSafePullMarkFromExistingClone(t *testing.T) {
	f := newRaceFixture(t, false)
	orig := out(t, f.a, "rev-parse", "HEAD")
	amendSeed(t, f)
	if err := SafePull(f.a); !errors.Is(err, ErrHistoryRewritten) {
		t.Fatalf("got %v", err)
	}
	if got := out(t, f.a, "rev-parse", markRef); got != orig {
		t.Fatalf("mark %s want %s", got, orig)
	}
}

func TestCommitAndPushRefusesRewrittenRemote(t *testing.T) {
	f := newRaceFixture(t, false)
	if err := SafePull(f.a); err != nil {
		t.Fatal(err)
	}
	before := out(t, f.a, "rev-parse", "HEAD")
	amendSeed(t, f)
	write(t, filepath.Join(f.a, "app", "prod", "k2"), "v\n")
	err := CommitAndPush(f.a, "x", "app")
	if !errors.Is(err, ErrHistoryRewritten) {
		t.Fatalf("got %v", err)
	}
	if out(t, f.a, "rev-parse", "HEAD") != before {
		t.Fatal("commit not rolled back")
	}
}

func TestAcceptRewrite(t *testing.T) {
	f := newRaceFixture(t, false)
	if err := SafePull(f.a); err != nil {
		t.Fatal(err)
	}
	amendSeed(t, f)
	if err := SafePull(f.a); !errors.Is(err, ErrHistoryRewritten) {
		t.Fatalf("got %v", err)
	}
	info, err := RewriteStatus(f.a)
	if err != nil {
		t.Fatal(err)
	}
	if !info.Rewritten || len(info.Dropped) != 1 || !strings.HasSuffix(info.Dropped[0], "seed") {
		t.Fatalf("info %+v", info)
	}
	if err := AcceptRewrite(f.a, info.Remote); err != nil {
		t.Fatal(err)
	}
	if out(t, f.a, "rev-parse", "HEAD") != info.Remote {
		t.Fatal("HEAD not at remote")
	}
	if err := SafePull(f.a); err != nil {
		t.Fatal(err)
	}
}

func TestAcceptRewriteStaleAndLocalChanges(t *testing.T) {
	f := newRaceFixture(t, false)
	if err := SafePull(f.a); err != nil {
		t.Fatal(err)
	}
	old := out(t, f.a, "rev-parse", "HEAD")
	amendSeed(t, f)
	file := filepath.Join(f.a, "local.txt")
	write(t, file, "x\n")
	info, err := RewriteStatus(f.a)
	if err != nil {
		t.Fatal(err)
	}
	if info.LocalChanges != 1 {
		t.Fatalf("LocalChanges %d", info.LocalChanges)
	}
	mark := out(t, f.a, "rev-parse", markRef)
	if err := AcceptRewrite(f.a, old); err == nil || !strings.Contains(err.Error(), "moved again") {
		t.Fatalf("got %v", err)
	}
	if out(t, f.a, "rev-parse", markRef) != mark {
		t.Fatal("mark moved")
	}
	if _, err := os.Stat(file); err != nil {
		t.Fatal("file gone")
	}
	if err := AcceptRewrite(f.a, info.Remote); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(file); err == nil {
		t.Fatal("file still there")
	}
}

// A rewrite that lands between CommitAndPush's pull and its push: the push is
// rejected, the retry's checked fetch refuses, and the commit is rolled back.
func TestCommitAndPushRefusesRewriteBetweenAttempts(t *testing.T) {
	f := newRaceFixture(t, false)
	if err := SafePull(f.a); err != nil {
		t.Fatal(err)
	}
	before := out(t, f.a, "rev-parse", "HEAD")
	testHookBeforePush = func(attempt int) {
		if attempt == 1 {
			amendSeed(t, f)
		}
	}
	write(t, filepath.Join(f.a, "app", "prod", "k2"), "v\n")
	err := CommitAndPush(f.a, "x", "app")
	if !errors.Is(err, ErrHistoryRewritten) {
		t.Fatalf("got %v", err)
	}
	if out(t, f.a, "rev-parse", "HEAD") != before {
		t.Fatal("commit not rolled back")
	}
}

// The mark follows our own push, so a rewrite of the commit we pushed last is
// refused too.
func TestSafePullRefusesRewriteOfOwnPush(t *testing.T) {
	f := newRaceFixture(t, false)
	write(t, filepath.Join(f.a, "app", "prod", "k2"), "v\n")
	if err := CommitAndPush(f.a, "own", "app"); err != nil {
		t.Fatal(err)
	}
	if out(t, f.a, "rev-parse", markRef) != out(t, f.a, "rev-parse", "HEAD") {
		t.Fatal("mark did not follow the push")
	}
	run(t, f.b, "pull", "-q", "--rebase")
	run(t, f.b, "commit", "-q", "--amend", "-m", "own rewritten")
	run(t, f.b, "push", "-q", "--force", "origin", "HEAD")
	if err := SafePull(f.a); !errors.Is(err, ErrHistoryRewritten) {
		t.Fatalf("got %v", err)
	}
}

// LocalChanges counts only what this clone has that the old remote did not:
// a HEAD behind the mark (a rolled-back CommitAndPush after its pull moved
// the mark) has nothing local.
func TestRewriteStatusHeadBehindMark(t *testing.T) {
	f := newRaceFixture(t, false)
	f.otherPush(t, "app/prod/k2", "2\n")
	if err := SafePull(f.a); err != nil {
		t.Fatal(err)
	}
	run(t, f.a, "reset", "-q", "--hard", "HEAD~1")
	run(t, f.b, "commit", "-q", "--amend", "-m", "rewritten")
	run(t, f.b, "push", "-q", "--force", "origin", "HEAD")
	info, err := RewriteStatus(f.a)
	if err != nil {
		t.Fatal(err)
	}
	if !info.Rewritten || info.LocalChanges != 0 {
		t.Fatalf("info %+v", info)
	}
}

// A staged rename counts its two paths once each (git status -z lists the
// old path of a rename as a separate entry without a status prefix).
func TestRewriteStatusRenameCounted(t *testing.T) {
	f := newRaceFixture(t, false)
	if err := SafePull(f.a); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(f.a, "machines", "m1.json"), "{\n  \"id\": \"m1\",\n  \"v\": 2\n}\n")
	run(t, f.a, "commit", "-qam", "local")
	run(t, f.a, "mv", "machines/m1.json", "machines/m2.json")
	amendSeed(t, f)
	info, err := RewriteStatus(f.a)
	if err != nil {
		t.Fatal(err)
	}
	if info.LocalChanges != 2 {
		t.Fatalf("LocalChanges %d, want 2 (machines/m1.json, machines/m2.json)", info.LocalChanges)
	}
}
