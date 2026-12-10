package git

import (
	"errors"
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
