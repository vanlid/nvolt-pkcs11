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
)

const remoteName = "origin"

// errSyncConflict prefixes every conflict error: the same file changed
// locally and on the remote, or the remote rotated a key under local edits. Local edits are kept;
// nothing is force-pushed.
var errSyncConflict = errors.New("sync conflict")

func (c *Client) clone(repoURL, dir string) error {
	_, err := git.PlainClone(dir, false, &git.CloneOptions{URL: repoURL, Auth: c.auth(repoURL)})
	if err != nil {
		return fmt.Errorf("clone %s: %w", repoURL, gitErr(err, false, c.tokenLabel(repoURL)))
	}
	return nil
}

// Sync fetches the remote and fast-forwards the clone. Local edits not yet
// pushed are kept on top. If a file changed both locally and remotely, it
// returns an error starting with "sync conflict" and leaves the clone as it
// was. It is SyncWithSummary without the summary.
func (c *Client) Sync(repoID string) error {
	_, err := c.SyncWithSummary(repoID)
	return err
}

// DiscardLocal drops every local change not yet pushed (Put/Delete/Grant and
// a failed Join's leftovers) and resets the clone to the remote head: the
// "keep remote" way out of a sync conflict. Unlocked keys of the repo are
// dropped (the remote may hold another master key).
func (c *Client) DiscardLocal(repoID string) error {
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
	rem, err := c.checkedFetch(g)
	if err != nil {
		return err
	}
	var target plumbing.Hash
	if rem != nil {
		target = rem.Hash
	} else {
		head, err := g.r.Head()
		if err != nil {
			return err
		}
		target = head.Hash()
	}
	if err := g.wt.Reset(&git.ResetOptions{Commit: target, Mode: git.HardReset}); err != nil {
		return err
	}
	if err := g.wt.Clean(&git.CleanOptions{Dir: true}); err != nil {
		return err
	}
	c.dropRepoKeys(r.ID)
	if rem != nil {
		return setSeen(g, rem.Hash)
	}
	return nil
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
	return c.push(r.ID, message, nil)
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
		return fmt.Errorf("fetch: %w", gitErr(err, false, c.tokenLabel(g.url)))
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

// changedPaths returns every path that differs between a and b, and the
// subset modified in place (present in both, content changed).
func changedPaths(a, b *object.Commit) (all, existed map[string]bool, err error) {
	all, existed = map[string]bool{}, map[string]bool{}
	if a.Hash == b.Hash {
		return all, existed, nil
	}
	ta, err := a.Tree()
	if err != nil {
		return nil, nil, err
	}
	tb, err := b.Tree()
	if err != nil {
		return nil, nil, err
	}
	chs, err := object.DiffTree(ta, tb)
	if err != nil {
		return nil, nil, err
	}
	for _, ch := range chs {
		if ch.From.Name != "" {
			all[ch.From.Name] = true
			if ch.To.Name == ch.From.Name {
				existed[ch.From.Name] = true
			}
		}
		if ch.To.Name != "" {
			all[ch.To.Name] = true
		}
	}
	return all, existed, nil
}

// fileAt returns the content of p in commit c (ok=false if absent).
func fileAt(c *object.Commit, p string) (data []byte, mode os.FileMode, ok bool, err error) {
	f, err := c.File(p)
	if errors.Is(err, object.ErrFileNotFound) {
		return nil, 0, false, nil
	}
	if err != nil {
		return nil, 0, false, err
	}
	s, err := f.Contents()
	if err != nil {
		return nil, 0, false, err
	}
	m, err := f.Mode.ToOSFileMode()
	if err != nil {
		m = 0o644
	}
	return []byte(s), m.Perm(), true, nil
}

// sameAsCommit reports whether the worktree file p equals p in c (both
// absent counts as equal).
func sameAsCommit(dir, p string, c *object.Commit) (bool, error) {
	want, _, ok, err := fileAt(c, p)
	if err != nil {
		return false, err
	}
	got, rerr := os.ReadFile(filepath.Join(dir, filepath.FromSlash(p)))
	if errors.Is(rerr, os.ErrNotExist) {
		return !ok, nil
	}
	if rerr != nil {
		return false, rerr
	}
	return ok && string(got) == string(want), nil
}

// vaultPath splits a repo-relative path inside a vault into project, area
// ("secrets" or "wrapped_keys") and environment. Project vault paths
// (".nvolt/.nvolt/..." as the CLI writes them, or ".nvolt/...") have
// project "".
func vaultPath(p string) (project, area, env string, ok bool) {
	s := strings.Split(p, "/")
	if len(s) > 1 && s[0] == ".nvolt" && s[1] == ".nvolt" {
		s = s[1:]
	}
	if len(s) < 4 {
		return "", "", "", false
	}
	if s[1] != "secrets" && s[1] != "wrapped_keys" {
		return "", "", "", false
	}
	project = s[0]
	if project == ".nvolt" {
		project = ""
	} else if strings.HasPrefix(project, ".") {
		return "", "", "", false
	}
	return project, s[1], s[2], true
}

// sync is Sync on one repo (caller holds c.mu). Afterwards HEAD is the remote
// head and every local change (uncommitted, or committed but never pushed)
// is an uncommitted change in the worktree.
//
// Local files are never rewritten: the remote's changes to other paths are
// written into the worktree first and only then is HEAD moved (mixed reset),
// so an interrupted sync leaves at worst worktree files equal to the remote,
// which the next sync recognises (same content is not a conflict).
//
// A path changed on both sides with different content is a conflict. So is a
// local edit in an environment whose existing wrap files the remote rewrote
// (master key rotation): the edit was made with the old key. Unlocked master
// keys of such environments are dropped.
func (c *Client) sync(repoID string) error {
	_, err := c.syncPull(repoID)
	return err
}

// syncPull is sync that also returns the commits it fast-forwarded over
// (reachable from the remote head but not from HEAD), the remote head first;
// empty when HEAD already had everything the remote has.
func (c *Client) syncPull(repoID string) (pulledOut []*object.Commit, err error) {
	dir := c.repoDir(repoID)
	g, err := c.open(dir)
	if err != nil {
		return nil, err
	}
	rootBefore := projectRoot(dir) // before the remote's files are written
	remC, err := c.checkedFetch(g)
	if err != nil {
		return nil, err
	}
	if remC == nil {
		return nil, nil // remote branch does not exist (yet)
	}
	// every successful return records the remote head as seen
	defer func() {
		if err == nil {
			err = setSeen(g, remC.Hash)
		}
	}()
	headRef, err := g.r.Head()
	if err != nil {
		return nil, err
	}
	headC, err := g.r.CommitObject(headRef.Hash())
	if err != nil {
		return nil, err
	}
	base := remC
	if headC.Hash != remC.Hash {
		ahead, err := remC.IsAncestor(headC)
		if err != nil {
			return nil, err
		}
		if !ahead {
			bases, err := headC.MergeBase(remC)
			if err != nil {
				return nil, err
			}
			if len(bases) == 0 {
				return nil, fmt.Errorf("%w: local and remote histories are unrelated", errSyncConflict)
			}
			base = bases[0]
		}
	}
	local, _, err := changedPaths(base, headC)
	if err != nil {
		return nil, err
	}
	dirty, err := dirtyPaths(g)
	if err != nil {
		return nil, err
	}
	for p := range dirty {
		local[p] = true
	}
	remote, remoteExisted, err := changedPaths(base, remC)
	if err != nil {
		return nil, err
	}

	// master key rotation on the remote: an existing wrap file rewritten in
	// place (grants add files, revocations delete them)
	type envKey struct{ project, env string }
	rotated := map[envKey]bool{}
	for p := range remoteExisted {
		if proj, area, env, ok := vaultPath(p); ok && area == "wrapped_keys" {
			rotated[envKey{proj, env}] = true
		}
	}
	for k := range rotated {
		c.dropKey(repoID, k.project, k.env)
	}
	var conflicts []string
	for p := range local {
		if proj, _, env, ok := vaultPath(p); ok && rotated[envKey{proj, env}] && !remote[p] {
			conflicts = append(conflicts, p+" (master key of "+env+" changed on the remote)")
		}
	}
	for p := range local {
		if !remote[p] {
			continue
		}
		same, err := sameAsCommit(dir, p, remC)
		if err != nil {
			return nil, err
		}
		if !same {
			conflicts = append(conflicts, p)
		}
	}
	if len(conflicts) > 0 {
		sort.Strings(conflicts)
		return nil, fmt.Errorf("%w: changed locally and on the remote: %s (local edits kept, not pushed)",
			errSyncConflict, strings.Join(conflicts, ", "))
	}
	if headC.Hash == remC.Hash {
		return nil, nil
	}
	pulled, err := commitsSince(remC, base)
	if err != nil {
		return nil, err
	}

	// bring the remote's other changes into the worktree, then move HEAD
	for p := range remote {
		if local[p] {
			continue // same content on both sides (checked above)
		}
		full := filepath.Join(dir, filepath.FromSlash(p))
		data, mode, ok, err := fileAt(remC, p)
		if err != nil {
			return nil, err
		}
		if !ok {
			if err := os.Remove(full); err != nil && !errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return nil, err
		}
		if err := writeFileAtomic(full, data, mode); err != nil {
			return nil, err
		}
	}
	if err := g.wt.Reset(&git.ResetOptions{Commit: remC.Hash, Mode: git.MixedReset}); err != nil {
		return nil, fmt.Errorf("fast-forward: %w", err)
	}
	// the remote added or removed .nvolt/.nvolt/: a project vault's content
	// root moved, so keys unlocked from the old one must not be used on it
	if detectKind(dir) == kindProject && projectRoot(dir) != rootBefore {
		c.dropRepoKeys(repoID)
	}
	return pulled, nil
}

// push syncs, commits (only paths when non-nil, else every change) and
// pushes. After sync HEAD equals the remote head, so the commit holds exactly
// the staged paths. On a failed push the commit is undone (changes stay in
// the worktree). Never forces.
func (c *Client) push(repoID, message string, paths []string) error {
	if err := c.sync(repoID); err != nil {
		return err
	}
	g, err := c.open(c.repoDir(repoID))
	if err != nil {
		return err
	}
	if paths == nil {
		// every change except temp files a killed atomic write left behind
		st, err := g.wt.Status()
		if err != nil {
			return err
		}
		for p, fs := range st {
			if strings.HasSuffix(p, ".tmp") || (fs.Worktree == git.Unmodified && fs.Staging == git.Unmodified) {
				continue
			}
			if fs.Worktree == git.Deleted {
				if _, err := g.wt.Remove(p); err != nil {
					return err
				}
				continue
			}
			if _, err := g.wt.Add(p); err != nil {
				return err
			}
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
	if !staged {
		return nil // sync left HEAD at the remote head: nothing to push
	}
	if _, err := g.wt.Commit(message, &git.CommitOptions{Author: &object.Signature{
		Name: "nvolt-mobile", Email: "nvolt-mobile@users.noreply.github.com", When: time.Now(),
	}}); err != nil {
		return err
	}
	err = g.r.Push(&git.PushOptions{
		RemoteName: remoteName,
		Auth:       c.auth(g.url),
		RefSpecs:   []gitconfig.RefSpec{gitconfig.RefSpec(g.branch.String() + ":" + g.branch.String())},
	})
	if err == nil || errors.Is(err, git.NoErrAlreadyUpToDate) {
		// our own push is accepted history: the mark follows it
		if h, herr := g.r.Head(); herr == nil {
			_ = setSeen(g, h.Hash())
		}
		return nil
	}
	if rerr := g.wt.Reset(&git.ResetOptions{Commit: headRef.Hash(), Mode: git.MixedReset}); rerr != nil {
		return fmt.Errorf("push: %w (and undoing the local commit failed: %v)", gitErr(err, true, c.tokenLabel(g.url)), rerr)
	}
	return fmt.Errorf("push: %w", gitErr(err, true, c.tokenLabel(g.url)))
}

// gitErr turns transport errors into messages the app can show. label names
// the token used ("GitHub token" or "token for <host>", Client.tokenLabel);
// the GitHub texts are the ones the apps match (VaultErrorText.token).
func gitErr(err error, writing bool, label string) error {
	msg := err.Error()
	github := label == "GitHub token"
	switch {
	case errors.Is(err, transport.ErrAuthenticationRequired) && !writing:
		return fmt.Errorf("%s missing or invalid: %w", label, err)
	case errors.Is(err, transport.ErrAuthenticationRequired), errors.Is(err, transport.ErrAuthorizationFailed),
		strings.Contains(msg, "403"):
		// writing: the fetch in the same Push already worked with this token
		switch {
		case writing && github:
			return fmt.Errorf("the GitHub token needs contents: write on this repo: %w", err)
		case writing:
			return fmt.Errorf("the %s needs write access to this repo: %w", label, err)
		case github:
			return fmt.Errorf("the GitHub token has no access to this repo (needs contents: read/write): %w", err)
		}
		return fmt.Errorf("the %s has no access to this repo (needs read/write access): %w", label, err)
	case errors.Is(err, transport.ErrRepositoryNotFound) && github:
		return fmt.Errorf("repository not found or the token cannot see it: %w", err)
	case errors.Is(err, transport.ErrRepositoryNotFound):
		// names the host's token: the apps' GitHub-token hint must not match
		return fmt.Errorf("repository not found or the %s cannot see it: %w", label, err)
	case errors.Is(err, git.ErrNonFastForwardUpdate), errors.Is(err, git.ErrForceNeeded),
		strings.Contains(msg, "non-fast-forward"), strings.Contains(msg, "fetch first"):
		return fmt.Errorf("%w: the remote changed meanwhile, sync and push again: %v", errSyncConflict, err)
	}
	return err
}
