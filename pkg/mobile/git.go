package mobile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	git "github.com/go-git/go-git/v5"
	gitconfig "github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/plumbing/transport"
	githttp "github.com/go-git/go-git/v5/plumbing/transport/http"
)

const remoteName = "origin"

// errSyncConflict prefixes every conflict error: the same file changed
// locally and on the remote (or histories diverged). Local edits are kept;
// nothing is force-pushed.
var errSyncConflict = errors.New("sync conflict")

func (c *Client) auth(url string) transport.AuthMethod {
	if c.token == "" || !(strings.HasPrefix(url, "https://") || strings.HasPrefix(url, "http://")) {
		return nil
	}
	return &githttp.BasicAuth{Username: "x-access-token", Password: c.token}
}

func (c *Client) clone(url, dir string) error {
	_, err := git.PlainClone(dir, false, &git.CloneOptions{URL: url, Auth: c.auth(url)})
	if err != nil {
		return fmt.Errorf("clone %s: %w", url, gitErr(err, false))
	}
	return nil
}

// Sync fetches the remote and fast-forwards the clone. Local edits not yet
// pushed are kept on top. If a file changed both locally and remotely, it
// returns an error starting with "sync conflict" and leaves the clone as it
// was.
func (c *Client) Sync(repoID string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	r, err := c.findRepo(repoID)
	if err != nil {
		return err
	}
	return c.sync(c.repoDir(r.ID))
}

// Push commits every local change (Put/Delete/Grant) with message and pushes
// it, after a Sync. A rejected push leaves the changes uncommitted locally.
func (c *Client) Push(repoID, message string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	r, err := c.findRepo(repoID)
	if err != nil {
		return err
	}
	if strings.TrimSpace(message) == "" {
		message = "nvolt: update secrets"
	}
	return c.push(c.repoDir(r.ID), message, nil)
}

type gitRepo struct {
	r      *git.Repository
	wt     *git.Worktree
	url    string
	branch plumbing.ReferenceName
}

func (c *Client) open(dir string) (*gitRepo, error) {
	r, err := git.PlainOpen(dir)
	if err != nil {
		return nil, err
	}
	wt, err := r.Worktree()
	if err != nil {
		return nil, err
	}
	head, err := r.Head()
	if err != nil {
		return nil, err
	}
	if !head.Name().IsBranch() {
		return nil, errors.New("clone is not on a branch")
	}
	rem, err := r.Remote(remoteName)
	if err != nil {
		return nil, err
	}
	var url string
	if us := rem.Config().URLs; len(us) > 0 {
		url = us[0]
	}
	return &gitRepo{r: r, wt: wt, url: url, branch: head.Name()}, nil
}

func (g *gitRepo) remoteRef() plumbing.ReferenceName {
	return plumbing.NewRemoteReferenceName(remoteName, g.branch.Short())
}

func (c *Client) fetch(g *gitRepo) error {
	err := g.r.Fetch(&git.FetchOptions{RemoteName: remoteName, Auth: c.auth(g.url)})
	if err != nil && !errors.Is(err, git.NoErrAlreadyUpToDate) {
		return fmt.Errorf("fetch: %w", gitErr(err, false))
	}
	return nil
}

// dirtyPaths lists files (repo-relative, slash form) changed in the worktree
// or index relative to HEAD, untracked files included.
func dirtyPaths(g *gitRepo) (map[string]bool, error) {
	st, err := g.wt.Status()
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for p, s := range st {
		if s.Worktree != git.Unmodified || s.Staging != git.Unmodified {
			out[p] = true
		}
	}
	return out, nil
}

func changedPaths(a, b *object.Commit) (map[string]bool, error) {
	ta, err := a.Tree()
	if err != nil {
		return nil, err
	}
	tb, err := b.Tree()
	if err != nil {
		return nil, err
	}
	chs, err := object.DiffTree(ta, tb)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, ch := range chs {
		if ch.From.Name != "" {
			out[ch.From.Name] = true
		}
		if ch.To.Name != "" {
			out[ch.To.Name] = true
		}
	}
	return out, nil
}

type savedFile struct {
	data    []byte
	mode    os.FileMode
	deleted bool
}

// sync is Sync on an opened clone dir (caller holds c.mu). Local changes
// (uncommitted, or committed but not pushed) are carried over onto the
// remote head as uncommitted changes; overlapping files are a conflict.
func (c *Client) sync(dir string) error {
	g, err := c.open(dir)
	if err != nil {
		return err
	}
	if err := c.fetch(g); err != nil {
		return err
	}
	remRef, err := g.r.Reference(g.remoteRef(), true)
	if errors.Is(err, plumbing.ErrReferenceNotFound) {
		return nil // remote branch does not exist (yet)
	}
	if err != nil {
		return err
	}
	headRef, err := g.r.Head()
	if err != nil {
		return err
	}
	if headRef.Hash() == remRef.Hash() {
		return nil
	}
	headC, err := g.r.CommitObject(headRef.Hash())
	if err != nil {
		return err
	}
	remC, err := g.r.CommitObject(remRef.Hash())
	if err != nil {
		return err
	}
	if ahead, err := remC.IsAncestor(headC); err != nil {
		return err
	} else if ahead {
		return nil // only local commits; Push sends them
	}
	bases, err := headC.MergeBase(remC)
	if err != nil {
		return err
	}
	if len(bases) == 0 {
		return fmt.Errorf("%w: local and remote histories are unrelated", errSyncConflict)
	}
	base := bases[0]
	local, err := changedPaths(base, headC)
	if err != nil {
		return err
	}
	dirty, err := dirtyPaths(g)
	if err != nil {
		return err
	}
	for p := range dirty {
		local[p] = true
	}
	remote, err := changedPaths(base, remC)
	if err != nil {
		return err
	}
	var both []string
	for p := range local {
		if remote[p] {
			both = append(both, p)
		}
	}
	if len(both) > 0 {
		sort.Strings(both)
		return fmt.Errorf("%w: changed locally and on the remote: %s (local edits kept, not pushed)",
			errSyncConflict, strings.Join(both, ", "))
	}

	// Save the local versions, move to the remote head, put them back.
	saved := map[string]savedFile{}
	for p := range local {
		full := filepath.Join(dir, filepath.FromSlash(p))
		fi, err := os.Lstat(full)
		if errors.Is(err, os.ErrNotExist) {
			saved[p] = savedFile{deleted: true}
			continue
		}
		if err != nil {
			return err
		}
		if fi.IsDir() {
			continue
		}
		b, err := os.ReadFile(full)
		if err != nil {
			return err
		}
		saved[p] = savedFile{data: b, mode: fi.Mode().Perm()}
	}
	if err := g.wt.Reset(&git.ResetOptions{Commit: remC.Hash, Mode: git.HardReset}); err != nil {
		return fmt.Errorf("fast-forward: %w", err)
	}
	for p, f := range saved {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if f.deleted {
			if err := os.Remove(full); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(full, f.data, f.mode); err != nil {
			return err
		}
	}
	return nil
}

// push syncs, commits (only paths when non-nil, else every change) and
// pushes. On a failed push the commit is undone (changes stay in the
// worktree) and HEAD is back at the remote head. Never forces.
func (c *Client) push(dir, message string, paths []string) error {
	if err := c.sync(dir); err != nil {
		return err
	}
	g, err := c.open(dir)
	if err != nil {
		return err
	}
	if paths == nil {
		if err := g.wt.AddWithOptions(&git.AddOptions{All: true}); err != nil {
			return err
		}
	} else {
		for _, p := range paths {
			if _, err := g.wt.Add(p); err != nil {
				return err
			}
		}
	}
	headRef, err := g.r.Head()
	if err != nil {
		return err
	}
	st, err := g.wt.Status()
	if err != nil {
		return err
	}
	staged := false
	for _, s := range st {
		if s.Staging != git.Unmodified && s.Staging != git.Untracked {
			staged = true
			break
		}
	}
	if staged {
		_, err = g.wt.Commit(message, &git.CommitOptions{Author: &object.Signature{
			Name: "nvolt-mobile", Email: "nvolt-mobile@users.noreply.github.com", When: time.Now(),
		}})
		if err != nil {
			return err
		}
	}
	err = g.r.Push(&git.PushOptions{
		RemoteName: remoteName,
		Auth:       c.auth(g.url),
		RefSpecs:   []gitconfig.RefSpec{gitconfig.RefSpec(g.branch.String() + ":" + g.branch.String())},
	})
	if err == nil || errors.Is(err, git.NoErrAlreadyUpToDate) {
		return nil
	}
	if staged {
		if rerr := g.wt.Reset(&git.ResetOptions{Commit: headRef.Hash(), Mode: git.MixedReset}); rerr != nil {
			return fmt.Errorf("push: %w (and undoing the local commit failed: %v)", gitErr(err, true), rerr)
		}
	}
	return fmt.Errorf("push: %w", gitErr(err, true))
}

// gitErr turns transport errors into messages the app can show.
func gitErr(err error, writing bool) error {
	msg := err.Error()
	switch {
	case errors.Is(err, transport.ErrAuthenticationRequired):
		return fmt.Errorf("GitHub token missing or invalid: %w", err)
	case errors.Is(err, transport.ErrAuthorizationFailed), strings.Contains(msg, "403"):
		if writing {
			return fmt.Errorf("the GitHub token needs contents: write on this repo: %w", err)
		}
		return fmt.Errorf("the GitHub token has no access to this repo (needs contents: read/write): %w", err)
	case errors.Is(err, transport.ErrRepositoryNotFound):
		return fmt.Errorf("repository not found or the token cannot see it: %w", err)
	case errors.Is(err, git.ErrNonFastForwardUpdate), errors.Is(err, git.ErrForceNeeded),
		strings.Contains(msg, "non-fast-forward"), strings.Contains(msg, "fetch first"):
		return fmt.Errorf("%w: the remote changed meanwhile, sync and push again: %v", errSyncConflict, err)
	}
	return err
}
