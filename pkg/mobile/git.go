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
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/plumbing/transport"

	"github.com/iluxav/nvolt/pkg/core/vaultops"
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
	return checkVaultArea(dir)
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
	if err := checkVaultArea(c.repoDir(r.ID)); err != nil {
		c.dropRepoKeys(r.ID)
		return err
	}
	c.dropRepoKeys(r.ID)
	if rem != nil {
		if err := setSeen(g, rem.Hash); err != nil {
			return err
		}
	}
	// what the new tree teaches the trust store (review 25.4 C-L4)
	return c.syncTrust(r.ID)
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
	if err := checkRepoPath(p); err != nil {
		return nil, 0, false, err
	}
	f, err := c.File(p)
	if errors.Is(err, object.ErrFileNotFound) {
		return nil, 0, false, nil
	}
	if err != nil {
		return nil, 0, false, err
	}
	if f.Mode == filemode.Symlink || f.Mode == filemode.Submodule {
		return nil, 0, false, linkErr(p)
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

// Vault path areas (vaultPath).
const (
	areaSecrets     = "secrets"
	areaWrappedKeys = "wrapped_keys"
	// signed vaults (release 1.0.25.3): per-environment key info and
	// rotation-pending files, <project>/keyinfo/<env>.json and
	// <project>/rotation-pending/<env>.json
	areaKeyInfo = "keyinfo"
	areaPending = "rotation-pending"
)

// vaultPath splits a repo-relative path inside a vault into project, area
// (secrets, wrapped_keys, and in signed vaults keyinfo, rotation-pending)
// and environment. Project vault paths (".nvolt/.nvolt/..." as the CLI
// writes them, or ".nvolt/...") have project "".
func vaultPath(p string) (project, area, env string, ok bool) {
	s := strings.Split(p, "/")
	if len(s) > 1 && s[0] == ".nvolt" && s[1] == ".nvolt" {
		s = s[1:]
	}
	switch {
	case len(s) >= 4 && (s[1] == areaSecrets || s[1] == areaWrappedKeys):
		area, env = s[1], s[2]
	case len(s) == 3 && (s[1] == areaKeyInfo || s[1] == areaPending) && strings.HasSuffix(s[2], ".json"):
		area, env = s[1], strings.TrimSuffix(s[2], ".json")
	default:
		return "", "", "", false
	}
	project = s[0]
	if project == ".nvolt" {
		project = ""
	} else if strings.HasPrefix(project, ".") {
		return "", "", "", false
	}
	return project, area, env, true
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
// empty when HEAD already had everything the remote has. After the pull it
// updates the trust store of a signed vault (syncTrust).
func (c *Client) syncPull(repoID string) ([]*object.Commit, error) {
	pulled, err := c.syncPullGit(repoID)
	if err != nil {
		return nil, err
	}
	if err := c.syncTrust(repoID); err != nil {
		return nil, err
	}
	return pulled, nil
}

// syncTrust runs after every successful pull (files are in the worktree;
// git cannot refuse them, but nothing unverified is ever used):
//
//   - unsigned vault: nothing, unless this device pinned the location as a
//     signed vault (vaultops.CheckNotDowngraded: refused, keys dropped);
//   - signed vault not pinned yet (another machine switched it to signed, or
//     the repo was added without the QR vault ID): every unlocked key of the
//     repo is dropped and the "confirm the vault ID first" error returned;
//     VaultStatus then shows the trust sheet (switched when added unsigned);
//   - signed vault: membership is resolved with the remembered removals and
//     the trust store updated (Signed.Commit: keys learnt, accepted removals
//     remembered even if a later history drops their files), and every
//     environment's key chain is checked against it: a fork or re-created
//     environment drops the repo's keys and fails with ErrEnvFork. Files that
//     do not verify are not an error here: the operation that needs one
//     fails with its path.
func (c *Client) syncTrust(repoID string) error {
	r, err := c.findRepo(repoID)
	if err != nil {
		return err
	}
	v, err := c.signedViewEntry(r, "")
	if err != nil {
		return err
	}
	tr, tp, err := c.loadTrust(r)
	if err != nil {
		return err
	}
	if !vaultops.IsSigned(v) {
		if err := vaultops.CheckNotDowngraded(v, tr); err != nil {
			c.dropRepoKeys(repoID)
			return err
		}
		return nil
	}
	sv, err := vaultops.OpenSigned(v, tr)
	var np *vaultops.NotPinnedError
	if errors.As(err, &np) {
		c.dropRepoKeys(repoID)
		return &confirmFirstError{np: np}
	}
	if err != nil {
		c.dropRepoKeys(repoID)
		return err
	}
	// every project's environments (an org vault: one Signed per project,
	// sharing the trust store)
	views := []*vaultops.Signed{sv}
	if dir := c.repoDir(r.ID); detectKind(dir) == kindOrg {
		ps, err := orgProjects(dir)
		if err != nil {
			return err
		}
		for _, p := range ps {
			if p == sv.Project {
				continue
			}
			pv, _, err := c.vaultForEntry(r, p)
			if err != nil {
				return err
			}
			o, err := vaultops.OpenSigned(pv, tr)
			if err != nil {
				return err
			}
			views = append(views, o)
		}
	}
	for _, s := range views {
		var envs []string
		files, err := os.ReadDir(filepath.Join(filepath.Dir(s.SecretsDir), areaKeyInfo))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		for _, f := range files {
			if env, ok := strings.CutSuffix(f.Name(), ".json"); ok && !f.IsDir() {
				envs = append(envs, env)
			}
		}
		for _, env := range envs {
			if _, err := s.EnvState(env); errors.Is(err, vaultops.ErrEnvFork) {
				c.dropRepoKeys(repoID)
				return err
			}
		}
	}
	return sv.Commit(tp)
}

// syncPullGit is syncPull's git part.
func (c *Client) syncPullGit(repoID string) (pulledOut []*object.Commit, err error) {
	dir := c.repoDir(repoID)
	g, err := c.open(dir)
	if err != nil {
		return nil, err
	}
	if err := checkVaultArea(dir); err != nil {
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
	// place (grants add files, revocations delete them), or a signed vault's
	// keyinfo/<env>.json rewritten (a new key)
	type envKey struct{ project, env string }
	rotated := map[envKey]bool{}
	for p := range remoteExisted {
		if proj, area, env, ok := vaultPath(p); ok && (area == areaWrappedKeys || area == areaKeyInfo) {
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
		full, err := safeRepoPath(dir, p)
		if err != nil {
			return nil, err
		}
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
