package mobile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
)

// syncSummary is the JSON SyncWithSummary returns.
type syncSummary struct {
	// Pulled counts the commits the sync fast-forwarded over: reachable from
	// the remote head, not from the local HEAD before the sync.
	Pulled int `json:"pulled"`
	// Head is the subject of the newest pulled commit (the remote head), ""
	// when nothing was pulled.
	Head string `json:"head"`
	// LocalUnpushed counts the files that differ from the remote head after
	// the sync and that Push would publish.
	LocalUnpushed int `json:"local_unpushed"`
}

// SyncWithSummary is Sync reporting what happened, as JSON
// {"pulled": n, "head": "subject", "local_unpushed": n}:
//
//   - pulled: commits fast-forwarded over (0 when already up to date);
//   - head: first line of the newest pulled commit's message, control
//     characters removed, at most 60 runes ("" when pulled is 0);
//   - local_unpushed: files with local changes not on the remote: every
//     Put/Delete/Grant (and Join leftover) not pushed yet, plus the files of
//     local commits the remote does not have (a sync turns those into worktree
//     changes). Counted per file (one secret or wrap is one file); temp files
//     of a killed write are skipped as Push skips them. 0 after a successful
//     Push.
//
// Errors are those of Sync; on an error the summary is "". SyncMessage turns
// the summary into the text both apps show.
func (c *Client) SyncWithSummary(repoID string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	r, err := c.findRepo(repoID)
	if err != nil {
		return "", err
	}
	pulled, err := c.syncPull(r.ID)
	if err != nil {
		return "", err
	}
	s := syncSummary{Pulled: len(pulled)}
	if len(pulled) > 0 {
		s.Head = commitSubject(pulled[0].Message)
	}
	if s.LocalUnpushed, err = c.localUnpushed(r.ID); err != nil {
		return "", err
	}
	return jsonString(s)
}

// commitsSince lists the commits reachable from tip but not from base,
// tip first.
func commitsSince(tip, base *object.Commit) ([]*object.Commit, error) {
	known := map[plumbing.Hash]bool{}
	err := object.NewCommitPreorderIter(base, nil, nil).ForEach(func(c *object.Commit) error {
		known[c.Hash] = true
		return nil
	})
	if err != nil {
		return nil, err
	}
	var out []*object.Commit
	it := object.NewCommitPreorderIter(tip, known, nil)
	for {
		c, err := it.Next()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
}

// localUnpushed counts the changed files Push would commit. Call it after a
// sync: HEAD is then the remote head (or the remote branch does not exist
// yet), so every local change is a worktree change.
func (c *Client) localUnpushed(repoID string) (int, error) {
	g, err := c.open(c.repoDir(repoID))
	if err != nil {
		return 0, err
	}
	dirty, err := dirtyPaths(g)
	if err != nil {
		return 0, err
	}
	n := 0
	for p := range dirty {
		if !strings.HasSuffix(p, ".tmp") {
			n++
		}
	}
	return n, nil
}

// subjectMax is the longest commit subject in a summary, in runes.
const subjectMax = 60

// commitSubject returns the first line of msg, safe to show: invalid UTF-8
// replaced, tabs turned into spaces, other control characters dropped,
// trimmed, and cut to subjectMax runes (ending in "…" when cut).
func commitSubject(msg string) string {
	line, _, _ := strings.Cut(msg, "\n")
	line = strings.ToValidUTF8(line, "�")
	var b strings.Builder
	for _, r := range line {
		switch {
		case r == '\t':
			b.WriteRune(' ')
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r): // also bidi/zero-width (review 25.4 C-N5)
		default:
			b.WriteRune(r)
		}
	}
	s := strings.TrimSpace(b.String())
	if utf8.RuneCountInString(s) <= subjectMax {
		return s
	}
	rs := []rune(s)
	return strings.TrimSpace(string(rs[:subjectMax-1])) + "…"
}

// SyncMessage renders a SyncWithSummary result as the one text both apps
// show:
//
//	"Updated: N new change(s) (latest: <subject>)"  (no "(latest: …)" without a subject)
//	"Already up to date"
//
// followed by " · N local change(s) not pushed" when local_unpushed > 0.
// Anything that is not a well-formed summary gives "Synced".
func SyncMessage(summaryJSON string) string {
	const fallback = "Synced"
	var s struct {
		Pulled        *int   `json:"pulled"`
		Head          string `json:"head"`
		LocalUnpushed *int   `json:"local_unpushed"`
	}
	d := json.NewDecoder(strings.NewReader(summaryJSON))
	if err := d.Decode(&s); err != nil || s.Pulled == nil || s.LocalUnpushed == nil ||
		*s.Pulled < 0 || *s.LocalUnpushed < 0 {
		return fallback
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return fallback // trailing data
	}
	var b bytes.Buffer
	if *s.Pulled > 0 {
		fmt.Fprintf(&b, "Updated: %d new change(s)", *s.Pulled)
		if h := commitSubject(s.Head); h != "" {
			fmt.Fprintf(&b, " (latest: %s)", h)
		}
	} else {
		b.WriteString("Already up to date")
	}
	if *s.LocalUnpushed > 0 {
		fmt.Fprintf(&b, " · %d local change(s) not pushed", *s.LocalUnpushed)
	}
	return b.String()
}
