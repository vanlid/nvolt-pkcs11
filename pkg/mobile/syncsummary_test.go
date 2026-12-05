package mobile

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	git "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing/object"
)

type summary struct {
	Pulled        int    `json:"pulled"`
	Head          string `json:"head"`
	LocalUnpushed int    `json:"local_unpushed"`
}

func syncSum(t *testing.T, c *Client, id string) summary {
	t.Helper()
	s, err := c.SyncWithSummary(id)
	if err != nil {
		t.Fatal(err)
	}
	var out summary
	if err := json.Unmarshal([]byte(s), &out); err != nil {
		t.Fatalf("%q: %v", s, err)
	}
	for _, k := range []string{`"pulled":`, `"head":`, `"local_unpushed":`} {
		if !strings.Contains(s, k) {
			t.Fatalf("missing %s in %s", k, s)
		}
	}
	return out
}

func TestSyncSummaryUpToDate(t *testing.T) {
	e := setupOrg(t, true)
	if got := syncSum(t, e.phone, e.phID); got != (summary{}) {
		t.Fatalf("got %+v", got)
	}
}

func TestSyncSummaryPulledSeveral(t *testing.T) {
	e := setupOrg(t, true)
	for i, k := range []string{"A", "B", "C"} {
		if err := e.lap.Put(e.lapID, "demo", "default", k, k); err != nil {
			t.Fatal(err)
		}
		msg := "laptop change " + k
		if i == 2 {
			msg = "add C\n\nbody text"
		}
		if err := e.lap.Push(e.lapID, msg); err != nil {
			t.Fatal(err)
		}
	}
	got := syncSum(t, e.phone, e.phID)
	if got != (summary{Pulled: 3, Head: "add C"}) {
		t.Fatalf("got %+v", got)
	}
	if k := js(t)(e.phone.ListKeys(e.phID, "demo", "default")); strings.Join(k, ",") != "A,API_KEY,B,C" {
		t.Fatalf("not fast-forwarded: %v", k)
	}
	if got := syncSum(t, e.phone, e.phID); got != (summary{}) {
		t.Fatalf("second sync %+v", got)
	}
}

func TestSyncSummaryLocalPending(t *testing.T) {
	e := setupOrg(t, true)
	for _, k := range []string{"P1", "P2"} {
		if err := e.phone.Put(e.phID, "demo", "default", k, "p"); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.lap.Put(e.lapID, "demo", "default", "L", "l"); err != nil {
		t.Fatal(err)
	}
	if err := e.lap.Push(e.lapID, "laptop"); err != nil {
		t.Fatal(err)
	}
	if got := syncSum(t, e.phone, e.phID); got != (summary{Pulled: 1, Head: "laptop", LocalUnpushed: 2}) {
		t.Fatalf("got %+v", got)
	}
	// deletes count too; a killed atomic write's .tmp does not
	if err := e.phone.Delete(e.phID, "demo", "default", "API_KEY"); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(e.phone.repoDir(e.phID), "demo", "secrets", "default", "Z.enc.json.tmp"), []byte("x"), 0o644)
	if got := syncSum(t, e.phone, e.phID); got != (summary{LocalUnpushed: 3}) {
		t.Fatalf("got %+v", got)
	}
	if err := e.phone.Push(e.phID, "phone"); err != nil {
		t.Fatal(err)
	}
	if got := syncSum(t, e.phone, e.phID); got != (summary{}) {
		t.Fatalf("after push %+v", got)
	}
}

func TestSyncSummaryLocalCommitAhead(t *testing.T) {
	e := setupOrg(t, true)
	if err := e.phone.Put(e.phID, "demo", "default", "C1", "c"); err != nil {
		t.Fatal(err)
	}
	r, err := git.PlainOpen(e.phone.repoDir(e.phID))
	if err != nil {
		t.Fatal(err)
	}
	wt, _ := r.Worktree()
	if err := wt.AddWithOptions(&git.AddOptions{All: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := wt.Commit("local only", &git.CommitOptions{Author: &object.Signature{Name: "t", Email: "t@t", When: time.Now()}}); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Put(e.phID, "demo", "default", "C2", "c"); err != nil {
		t.Fatal(err)
	}
	if got := syncSum(t, e.phone, e.phID); got != (summary{LocalUnpushed: 2}) {
		t.Fatalf("got %+v", got)
	}
}

func TestSyncSummaryConflict(t *testing.T) {
	e := setupOrg(t, true)
	if err := e.lap.Put(e.lapID, "demo", "default", "API_KEY", "l"); err != nil {
		t.Fatal(err)
	}
	if err := e.lap.Push(e.lapID, "l"); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Put(e.phID, "demo", "default", "API_KEY", "p"); err != nil {
		t.Fatal(err)
	}
	s, err := e.phone.SyncWithSummary(e.phID)
	if !errors.Is(err, errSyncConflict) || !strings.HasPrefix(err.Error(), "sync conflict") || s != "" {
		t.Fatalf("%q %v", s, err)
	}
	if err2 := e.phone.Sync(e.phID); err2 == nil || err2.Error() != err.Error() {
		t.Fatalf("Sync differs: %v vs %v", err2, err)
	}
}

func TestSyncSummaryRotation(t *testing.T) {
	e := setupOrg(t, true)
	pi := e.phoneI
	if err := e.phone.Put(e.phID, "demo", "default", "NEW_KEY", "old-key"); err != nil {
		t.Fatal(err)
	}
	rotate(t, e)
	if _, err := e.phone.SyncWithSummary(e.phID); !errors.Is(err, errSyncConflict) || !strings.Contains(err.Error(), "master key") {
		t.Fatalf("sync after rotation: %v", err)
	}
	if _, err := e.phone.Reveal(e.phID, "demo", "default", "API_KEY"); !errors.Is(err, errLocked) {
		t.Fatalf("stale key kept: %v", err)
	}
	if err := e.phone.DiscardLocal(e.phID); err != nil {
		t.Fatal(err)
	}
	if got := syncSum(t, e.phone, e.phID); got != (summary{}) {
		t.Fatalf("after discard %+v", got)
	}
	// rotation without local edits: pulled, key dropped, no conflict
	if err := e.phone.Unlock(e.phID, "demo", "default", pi.id, pi.ck, pi.s, pi.blob); err != nil {
		t.Fatal(err)
	}
	rotate(t, e)
	if got := syncSum(t, e.phone, e.phID); got != (summary{Pulled: 1, Head: "rotate"}) {
		t.Fatalf("got %+v", got)
	}
	if _, err := e.phone.Reveal(e.phID, "demo", "default", "API_KEY"); !errors.Is(err, errLocked) {
		t.Fatalf("stale key kept: %v", err)
	}
}

func TestCommitSubject(t *testing.T) {
	long := strings.Repeat("é", 70)
	cases := map[string]string{
		"":                          "",
		"one line":                  "one line",
		"  first\r\nsecond":         "first",
		"tab\there\x1b[31mred\x7f!": "tab here[31mred!",
		"\n\nafter blank":           "",
		"bad \xff utf8":             "bad � utf8",
	}
	for in, want := range cases {
		if got := commitSubject(in); got != want {
			t.Errorf("commitSubject(%q) = %q, want %q", in, got, want)
		}
	}
	got := commitSubject(long)
	if n := utf8.RuneCountInString(got); n != subjectMax || !utf8.ValidString(got) || !strings.HasSuffix(got, "…") {
		t.Fatalf("truncated %q (%d runes)", got, n)
	}
	if exact := strings.Repeat("x", subjectMax); commitSubject(exact) != exact {
		t.Fatal("exact-length subject truncated")
	}
}

func TestSyncMessage(t *testing.T) {
	cases := map[string]string{
		`{"pulled":0,"head":"","local_unpushed":0}`:            "Already up to date",
		`{"pulled":3,"head":"add C","local_unpushed":0}`:       "Updated: 3 new change(s) (latest: add C)",
		`{"pulled":1,"head":"","local_unpushed":0}`:            "Updated: 1 new change(s)",
		`{"pulled":1,"head":"x","local_unpushed":2}`:           "Updated: 1 new change(s) (latest: x) · 2 local change(s) not pushed",
		`{"pulled":0,"head":"","local_unpushed":1}`:            "Already up to date · 1 local change(s) not pushed",
		`{"pulled":0,"head":"x\u001b[2J","local_unpushed":0}`:  "Already up to date",
		`{"pulled":2,"head":"a\nb\u0007c","local_unpushed":0}`: "Updated: 2 new change(s) (latest: a)",
		"":                                   "Synced",
		"not json":                           "Synced",
		"[]":                                 "Synced",
		"null":                               "Synced",
		`{"head":"x"}`:                       "Synced",
		`{"pulled":"3","local_unpushed":0}`:  "Synced",
		`{"pulled":-1,"local_unpushed":0}`:   "Synced",
		`{"pulled":1,"local_unpushed":-2}`:   "Synced",
		`{"pulled":1.5,"local_unpushed":0}`:  "Synced",
		`{"pulled":0,"local_unpushed":0} xx`: "Synced",
	}
	for in, want := range cases {
		if got := SyncMessage(in); got != want {
			t.Errorf("SyncMessage(%q) = %q, want %q", in, got, want)
		}
	}
}
