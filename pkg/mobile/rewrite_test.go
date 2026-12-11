package mobile

import (
	"encoding/json"
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	git "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
)

func cliGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	full := append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"}, args...)
	out, err := exec.Command("git", full...).CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// rewriteRemote clones the remote with the git CLI, runs mutate (git args
// lists) and force-pushes.
func rewriteRemote(t *testing.T, url string, mutate ...[]string) {
	t.Helper()
	bare := strings.TrimPrefix(url, "file://")
	work := filepath.Join(t.TempDir(), "rw")
	cliGit(t, filepath.Dir(work), "clone", "-q", bare, work)
	for _, m := range mutate {
		cliGit(t, work, m...)
	}
	// The receiving side of a local push runs `git maintenance run --auto
	// --detach` in the bare repo; a detached run still writing there made
	// t.TempDir's cleanup fail with "directory not empty" on CI (git 2.56).
	// Only the bare repo's own config reaches receive-pack (-c and
	// GIT_CONFIG_* on the pushing side do not).
	cliGit(t, bare, "config", "receive.autogc", "false")
	cliGit(t, work, "push", "-q", "--force", "origin", "HEAD")
}

var amendLast = []string{"commit", "-q", "--amend", "-m", "rewritten"}

func orgWithPulledCommit(t *testing.T) *orgEnv {
	t.Helper()
	e := setupOrg(t, true)
	if err := e.lap.Put(e.lapID, "demo", "default", "K", "v1"); err != nil {
		t.Fatal(err)
	}
	if err := e.lap.Push(e.lapID, "add K"); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatal(err)
	}
	return e
}

func checkRefused(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, errHistoryRewritten) || errors.Is(err, errSyncConflict) || !strings.HasPrefix(err.Error(), "history rewritten") {
		t.Fatalf("want history rewritten, got %v", err)
	}
}

func TestSyncRefusesForcePush(t *testing.T) {
	e := orgWithPulledCommit(t)
	rewriteRemote(t, e.url, amendLast)
	checkRefused(t, e.phone.Sync(e.phID))
	checkRefused(t, e.phone.Sync(e.phID)) // sticky
	if v, err := e.phone.Reveal(e.phID, "demo", "default", "K"); err != nil || v != "v1" {
		t.Fatalf("%q %v", v, err)
	}
}

func TestSyncRefusesRewind(t *testing.T) {
	e := orgWithPulledCommit(t)
	rewriteRemote(t, e.url, []string{"reset", "-q", "--hard", "HEAD~1"})
	checkRefused(t, e.phone.Sync(e.phID))
	checkRefused(t, e.phone.Sync(e.phID))
}

func TestSyncMarkFromExistingClone(t *testing.T) {
	e := orgWithPulledCommit(t)
	r, err := git.PlainOpen(e.phone.repoDir(e.phID))
	if err != nil {
		t.Fatal(err)
	}
	head, _ := r.Head()
	if err := r.Storer.RemoveReference(plumbing.ReferenceName("refs/pqvolt/remote-seen/" + head.Name().Short())); err != nil {
		t.Fatal(err)
	}
	rewriteRemote(t, e.url, amendLast)
	checkRefused(t, e.phone.Sync(e.phID))
}

func TestDiscardLocalRefusesRewrite(t *testing.T) {
	e := orgWithPulledCommit(t)
	if err := e.phone.Put(e.phID, "demo", "default", "L", "local"); err != nil {
		t.Fatal(err)
	}
	rewriteRemote(t, e.url, amendLast)
	r, _ := git.PlainOpen(e.phone.repoDir(e.phID))
	before, _ := r.Head()
	checkRefused(t, e.phone.DiscardLocal(e.phID))
	after, _ := r.Head()
	if before.Hash() != after.Hash() {
		t.Fatal("HEAD moved")
	}
	if v, err := e.phone.Reveal(e.phID, "demo", "default", "L"); err != nil || v != "local" {
		t.Fatalf("local edit lost: %q %v", v, err)
	}
}

func TestRewriteStatusAndAccept(t *testing.T) {
	e := orgWithPulledCommit(t)
	if err := e.phone.Put(e.phID, "demo", "default", "L", "local"); err != nil {
		t.Fatal(err)
	}
	old := ""
	if r, err := git.PlainOpen(e.phone.repoDir(e.phID)); err == nil {
		h, _ := r.Head()
		old = h.Hash().String()
	}
	rewriteRemote(t, e.url, amendLast)
	checkRefused(t, e.phone.Sync(e.phID))
	js, err := e.phone.RewriteStatus(e.phID)
	if err != nil {
		t.Fatal(err)
	}
	var info struct {
		Rewritten    bool   `json:"rewritten"`
		Branch       string `json:"branch"`
		Seen, Remote string
		Dropped      []string `json:"dropped"`
		LocalChanges int      `json:"local_changes"`
	}
	if err := json.Unmarshal([]byte(js), &info); err != nil {
		t.Fatal(err)
	}
	if !info.Rewritten || len(info.Dropped) != 1 || info.LocalChanges < 1 || info.Remote == "" || info.Seen != old {
		t.Fatalf("status %s", js)
	}
	if err := e.phone.AcceptRewrite(e.phID, old); err == nil || !strings.Contains(err.Error(), "moved again") {
		t.Fatalf("stale accept: %v", err)
	}
	if err := e.phone.AcceptRewrite(e.phID, info.Remote); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.phone.Reveal(e.phID, "demo", "default", "L"); err == nil {
		t.Fatal("local Put survived the accept")
	}
	if _, err := e.phone.Reveal(e.phID, "demo", "default", "K"); err == nil {
		t.Fatal("environment still unlocked after accept")
	}
}

// local_changes counts only what this clone has that the old remote did not
// (as the CLI): a HEAD behind the mark has nothing local.
func TestRewriteStatusHeadBehindMark(t *testing.T) {
	skipFileRemotesOnWindows(t)
	e := orgWithPulledCommit(t)
	if err := e.lap.Put(e.lapID, "demo", "default", "K2", "v2"); err != nil {
		t.Fatal(err)
	}
	if err := e.lap.Push(e.lapID, "add K2"); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatal(err)
	}
	cliGit(t, e.phone.repoDir(e.phID), "reset", "-q", "--hard", "HEAD~1")
	rewriteRemote(t, e.url, amendLast)
	js, err := e.phone.RewriteStatus(e.phID)
	if err != nil {
		t.Fatal(err)
	}
	var info struct {
		Rewritten    bool `json:"rewritten"`
		LocalChanges int  `json:"local_changes"`
	}
	if err := json.Unmarshal([]byte(js), &info); err != nil {
		t.Fatal(err)
	}
	if !info.Rewritten || info.LocalChanges != 0 {
		t.Fatalf("status %s", js)
	}
}
