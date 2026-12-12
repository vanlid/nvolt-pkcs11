package mobile

import (
	"errors"
	"fmt"
	"strings"

	git "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
)

// errHistoryRewritten prefixes the error for a remote branch that no longer
// contains what this clone already pulled (force push, reset, rewind). It
// deliberately does not wrap errSyncConflict: "Discard local changes" must not
// become a one-tap way to accept a rewrite.
var errHistoryRewritten = errors.New("history rewritten")

// seenRef is the high-water mark: the last remote head this clone accepted.
func seenRef(g *gitRepo) plumbing.ReferenceName {
	return plumbing.ReferenceName("refs/pqvolt/remote-seen/" + g.branch.Short())
}

func setSeen(g *gitRepo, h plumbing.Hash) error {
	return g.r.Storer.SetReference(plumbing.NewHashReference(seenRef(g), h))
}

// fetchWithMark reads the mark (initializing a missing one from the
// remote-tracking ref as it was before the fetch), fetches, and returns the
// mark (zero when none) and the new remote head (nil when the remote branch
// does not exist). It does not move the mark.
func (c *Client) fetchWithMark(g *gitRepo) (plumbing.Hash, *object.Commit, error) {
	var mark plumbing.Hash
	if ref, err := g.r.Storer.Reference(seenRef(g)); err == nil {
		mark = ref.Hash()
	} else if ref, err := g.r.Storer.Reference(g.remoteRef()); err == nil {
		mark = ref.Hash()
		if err := setSeen(g, mark); err != nil {
			return plumbing.ZeroHash, nil, err
		}
	}
	if err := c.fetch(g); err != nil {
		return plumbing.ZeroHash, nil, err
	}
	ref, err := g.r.Reference(g.remoteRef(), true)
	if errors.Is(err, plumbing.ErrReferenceNotFound) {
		return mark, nil, nil
	}
	if err != nil {
		return plumbing.ZeroHash, nil, err
	}
	rem, err := g.r.CommitObject(ref.Hash())
	if err != nil {
		return plumbing.ZeroHash, nil, err
	}
	return mark, rem, nil
}

// rewritten reports whether rem no longer contains mark.
func rewritten(g *gitRepo, mark plumbing.Hash, rem *object.Commit) (bool, error) {
	if mark.IsZero() || rem == nil || mark == rem.Hash {
		return false, nil
	}
	markC, err := g.r.CommitObject(mark)
	if err != nil {
		return false, err
	}
	ok, err := markC.IsAncestor(rem)
	return !ok, err
}

// checkedFetch fetches and requires the remote head to be the mark or a
// descendant of it. Returns the remote head (nil when the remote branch does
// not exist yet). It does not move the mark.
func (c *Client) checkedFetch(g *gitRepo) (*object.Commit, error) {
	mark, rem, err := c.fetchWithMark(g)
	if err != nil {
		return nil, err
	}
	rw, err := rewritten(g, mark, rem)
	if err != nil {
		return nil, err
	}
	if rw {
		return nil, fmt.Errorf("%w: the remote branch %s no longer contains commit %s that this device already pulled (force push or reset); nothing was pulled. If the rewrite was intended, tap Review rewrite.",
			errHistoryRewritten, g.branch.Short(), mark.String()[:7])
	}
	return rem, nil
}

type rewriteInfo struct {
	Rewritten    bool     `json:"rewritten"`
	Branch       string   `json:"branch"`
	Seen         string   `json:"seen"`
	Remote       string   `json:"remote"`
	Dropped      []string `json:"dropped"`
	LocalChanges int      `json:"local_changes"`
}

// RewriteStatus fetches and reports whether the remote history was rewritten,
// as JSON {"rewritten": bool, "branch", "seen", "remote": <hex>, "dropped":
// ["<7 hex> <subject>", ...], "local_changes": n}. dropped lists the commits
// this device had that the remote no longer has; local_changes counts the
// files with local changes not pushed (they are discarded by AcceptRewrite).
func (c *Client) RewriteStatus(repoID string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	r, err := c.findRepo(repoID)
	if err != nil {
		return "", err
	}
	g, err := c.open(c.repoDir(r.ID))
	if err != nil {
		return "", err
	}
	mark, rem, err := c.fetchWithMark(g)
	if err != nil {
		return "", err
	}
	info := rewriteInfo{Branch: g.branch.Short(), Dropped: []string{}}
	if !mark.IsZero() {
		info.Seen = mark.String()
	}
	if rem != nil {
		info.Remote = rem.Hash.String()
	}
	if info.Rewritten, err = rewritten(g, mark, rem); err != nil {
		return "", err
	}
	if info.Rewritten {
		markC, err := g.r.CommitObject(mark)
		if err != nil {
			return "", err
		}
		dropped, err := commitsSince(markC, rem)
		if err != nil {
			return "", err
		}
		for _, d := range dropped {
			info.Dropped = append(info.Dropped, d.Hash.String()[:7]+" "+commitSubject(d.Message))
		}
		files, err := dirtyPaths(g)
		if err != nil {
			return "", err
		}
		if headRef, err := g.r.Head(); err == nil {
			if headC, err := g.r.CommitObject(headRef.Hash()); err == nil {
				// files in commits this clone has and the old remote did
				// not: since the merge base, so a HEAD behind the mark
				// counts nothing (as the CLI's diff mark...HEAD)
				if bases, err := markC.MergeBase(headC); err == nil && len(bases) > 0 {
					ahead, _, err := changedPaths(bases[0], headC)
					if err != nil {
						return "", err
					}
					for p := range ahead {
						files[p] = true
					}
				}
			}
		}
		for p := range files {
			if !strings.HasSuffix(p, ".tmp") {
				info.LocalChanges++
			}
		}
	}
	return jsonString(info)
}

// AcceptRewrite follows the rewritten history: refuses when the remote head
// is no longer expectRemote, else hard-resets to it (local changes not pushed
// are discarded), drops the repo's unlocked keys and moves the mark.
func (c *Client) AcceptRewrite(repoID, expectRemote string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	r, err := c.findRepo(repoID)
	if err != nil {
		return err
	}
	g, err := c.open(c.repoDir(r.ID))
	if err != nil {
		return err
	}
	_, rem, err := c.fetchWithMark(g)
	if err != nil {
		return err
	}
	if rem == nil || rem.Hash.String() != expectRemote {
		return errors.New("the remote moved again since the status was shown; review it again")
	}
	if err := g.wt.Reset(&git.ResetOptions{Commit: rem.Hash, Mode: git.HardReset}); err != nil {
		return err
	}
	if err := g.wt.Clean(&git.CleanOptions{Dir: true}); err != nil {
		return err
	}
	c.dropRepoKeys(r.ID)
	if err := checkVaultArea(c.repoDir(r.ID)); err != nil {
		return err
	}
	if err := setSeen(g, rem.Hash); err != nil {
		return err
	}
	return c.syncTrust(r.ID) // review 25.4 C-L4
}
