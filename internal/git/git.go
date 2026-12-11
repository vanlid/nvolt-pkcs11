package git

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Clone clones a Git repository to the specified path.
//
// The clone gets core.autocrlf=false in its own .git/config (never the
// user's global config): vault files are written by pqvolt with LF and
// never edited by hand, so the work tree should hold the repository's bytes
// exactly. With Git for Windows' default (system core.autocrlf=true) a
// checkout writes CRLF while pqvolt writes LF, and a file git checked out
// and pqvolt rewrote with the same content then shows as modified (git
// status compares sizes first) and blocks every later pull (rc2 PC finding
// 5). core.safecrlf only acts when a conversion happens, so with autocrlf
// off it needs no setting.
func Clone(repoURL, targetPath string) error {
	cmd := exec.Command("git", "clone", "-c", "core.autocrlf=false", repoURL, targetPath)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("git clone failed: %w\nOutput: %s", err, string(output))
	}
	return CheckNoLinks(targetPath)
}

// Pull fetches with the rewritten-history check (FetchChecked), rebases onto
// exactly the checked remote commit and records it as seen.
func Pull(repoPath string) error {
	head, err := FetchChecked(repoPath)
	if err != nil {
		return err
	}
	cmd := exec.Command("git", "-C", repoPath, "rebase", "-q", head)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("git pull failed: %w\nOutput: %s", err, string(output))
	}
	if err := CheckNoLinks(repoPath); err != nil {
		return err
	}
	return MarkSeen(repoPath, head)
}

// Add stages files for commit in the specified directory
func Add(repoPath string, paths ...string) error {
	args := append([]string{"-C", repoPath, "add"}, paths...)
	cmd := exec.Command("git", args...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("git add failed: %w\nOutput: %s", err, string(output))
	}
	return nil
}

// Commit creates a commit in the specified directory
func Commit(repoPath, message string) error {
	cmd := exec.Command("git", "-C", repoPath, "commit", "-m", message)
	output, err := cmd.CombinedOutput()
	if err != nil {
		// Check if there's nothing to commit
		if strings.Contains(string(output), "nothing to commit") {
			return nil
		}
		return fmt.Errorf("git commit failed: %w\nOutput: %s", err, string(output))
	}
	return nil
}

// Push pushes commits to remote in the specified directory
func Push(repoPath string) error {
	cmd := exec.Command("git", "-C", repoPath, "push")
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("git push failed: %w\nOutput: %s", err, string(output))
	}
	return nil
}

// Status returns the git status in the specified directory
func Status(repoPath string) (string, error) {
	cmd := exec.Command("git", "-C", repoPath, "status", "--porcelain")
	output, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("git status failed: %w\nOutput: %s", err, string(output))
	}
	return string(output), nil
}

// IsGitAvailable checks if git is available in PATH
func IsGitAvailable() bool {
	cmd := exec.Command("git", "--version")
	return cmd.Run() == nil
}

// IsGitRepo checks if a directory is a git repository
func IsGitRepo(path string) bool {
	cmd := exec.Command("git", "-C", path, "rev-parse", "--git-dir")
	return cmd.Run() == nil
}

// ParseRepoURL parses various repository formats and returns a Git URL
// Supports:
//   - org/repo                           -> git@github.com:org/repo.git
//   - org/repo.git                       -> git@github.com:org/repo.git
//   - git@github.com:org/repo.git        -> git@github.com:org/repo.git (as-is)
//   - https://github.com/org/repo.git    -> https://github.com/org/repo.git (as-is)
//   - git@gitlab.com:org/repo.git        -> git@gitlab.com:org/repo.git (as-is)
func ParseRepoURL(repoSpec string) (string, error) {
	repoSpec = strings.TrimSpace(repoSpec)

	// If it's already a full Git URL (SSH or HTTPS), use as-is
	if strings.HasPrefix(repoSpec, "git@") ||
		strings.HasPrefix(repoSpec, "https://") ||
		strings.HasPrefix(repoSpec, "http://") {
		return repoSpec, nil
	}

	// Parse org/repo or org/repo.git format
	parts := strings.Split(repoSpec, "/")
	if len(parts) != 2 {
		return "", fmt.Errorf("invalid repository format: expected 'org/repo', got '%s'", repoSpec)
	}

	org := strings.TrimSpace(parts[0])
	repo := strings.TrimSpace(parts[1])

	if org == "" || repo == "" {
		return "", fmt.Errorf("invalid repository format: org and repo cannot be empty")
	}

	// Remove .git suffix if present (we'll add it back)
	repo = strings.TrimSuffix(repo, ".git")

	// Default to GitHub SSH
	return fmt.Sprintf("git@github.com:%s/%s.git", org, repo), nil
}

// GetRepoPath extracts org and repo from org/repo string
func GetRepoPath(orgRepo string) (org string, repo string, err error) {
	parts := strings.Split(orgRepo, "/")
	if len(parts) != 2 {
		return "", "", fmt.Errorf("invalid repository format: expected 'org/repo', got '%s'", orgRepo)
	}

	org = strings.TrimSpace(parts[0])
	repo = strings.TrimSpace(parts[1])

	if org == "" || repo == "" {
		return "", "", fmt.Errorf("invalid repository format: org and repo cannot be empty")
	}

	return org, repo, nil
}

// HasUncommittedChanges checks if there are uncommitted changes
func HasUncommittedChanges(repoPath string) (bool, error) {
	status, err := Status(repoPath)
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(status) != "", nil
}

// HasConflicts checks if there are merge conflicts
func HasConflicts(repoPath string) (bool, error) {
	cmd := exec.Command("git", "-C", repoPath, "diff", "--name-only", "--diff-filter=U")
	output, err := cmd.CombinedOutput()
	if err != nil {
		return false, fmt.Errorf("failed to check for conflicts: %w", err)
	}
	return strings.TrimSpace(string(output)) != "", nil
}

// GetCurrentBranch returns the current branch name
func GetCurrentBranch(repoPath string) (string, error) {
	cmd := exec.Command("git", "-C", repoPath, "rev-parse", "--abbrev-ref", "HEAD")
	output, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("failed to get current branch: %w", err)
	}
	return strings.TrimSpace(string(output)), nil
}

// SafePull performs a pull and checks for conflicts
func SafePull(repoPath string) error {
	// Check if there are remote branches (skip pull for empty repos)
	hasRemote, err := HasRemoteBranches(repoPath)
	if err != nil {
		return fmt.Errorf("failed to check remote branches: %w", err)
	}

	// Skip pull for empty repositories
	if !hasRemote {
		return nil
	}

	// Check for uncommitted changes first
	hasChanges, err := HasUncommittedChanges(repoPath)
	if err != nil {
		return fmt.Errorf("failed to check for uncommitted changes: %w", err)
	}
	if hasChanges {
		healed, herr := healStatOnlyChanges(repoPath)
		if herr != nil {
			return fmt.Errorf("failed to check for uncommitted changes: %w", herr)
		}
		if !healed {
			return fmt.Errorf("cannot pull: you have uncommitted changes. Commit or stash them first")
		}
	}

	// Perform pull
	if err := Pull(repoPath); err != nil {
		return err
	}

	// Check for conflicts
	hasConflicts, err := HasConflicts(repoPath)
	if err != nil {
		return fmt.Errorf("failed to check for conflicts: %w", err)
	}
	if hasConflicts {
		return fmt.Errorf("merge conflicts detected. Please resolve them manually")
	}

	return nil
}

// healStatOnlyChanges handles a work tree that `git status` lists as
// modified although no file differs from the index once git's own
// line-ending conversion is applied: with core.autocrlf=true (Git for
// Windows' default, in clones made before pqvolt set core.autocrlf=false)
// a file checked out as CRLF and rewritten by pqvolt (or an older pqvolt's
// rollback) as LF has another size, which git status reports as " M",
// while `git diff` (which compares content) shows nothing. Such files are
// checked out again from the index (git writes them, with its conversion),
// which changes no content. Returns true when the work tree is clean
// afterwards; false (nothing touched) when there is any real change, a
// staged change or an untracked file.
func healStatOnlyChanges(repoPath string) (bool, error) {
	if err := exec.Command("git", "-C", repoPath, "diff", "--quiet").Run(); err != nil {
		return false, nil // real unstaged change (exit 1) or error
	}
	if err := exec.Command("git", "-C", repoPath, "diff", "--cached", "--quiet").Run(); err != nil {
		return false, nil
	}
	untracked, err := untrackedFiles(repoPath)
	if err != nil {
		return false, err
	}
	if len(untracked) > 0 {
		return false, nil
	}
	cmd := exec.Command("git", "-C", repoPath, "checkout", "--", ".")
	if o, err := cmd.CombinedOutput(); err != nil {
		return false, fmt.Errorf("git checkout failed: %w\nOutput: %s", err, string(o))
	}
	return isClean(repoPath)
}

func isClean(repoPath string) (bool, error) {
	changed, err := HasUncommittedChanges(repoPath)
	return !changed, err
}

// HasRemoteBranches checks if the repository has any remote branches
func HasRemoteBranches(repoPath string) (bool, error) {
	cmd := exec.Command("git", "-C", repoPath, "ls-remote", "--heads", "origin")
	output, err := cmd.CombinedOutput()
	if err != nil {
		return false, fmt.Errorf("failed to check remote branches: %w", err)
	}
	return strings.TrimSpace(string(output)) != "", nil
}

// pushAttempts bounds CommitAndPush's pull-rebase-push loop; pushBackoff is
// the pause before attempt n+1 (n starting at 1). Variables so tests can
// shorten them.
var (
	pushAttempts = 3
	pushBackoff  = func(attempt int) time.Duration { return time.Duration(attempt) * 300 * time.Millisecond }
	// testHookBeforePush, when set (tests only), runs right before each push.
	testHookBeforePush func(attempt int)
)

// pushRaceMarkers are git push outputs that mean "someone else updated the
// branch in between" (the remote moved after our pull): a fresh pull
// --rebase and another push can succeed. Anything else (a hook that
// declines, no permission, network) is not retried.
var pushRaceMarkers = []string{
	"(fetch first)",
	"non-fast-forward",
	"cannot lock ref",
	"failed to update ref",
	"incorrect old value",
	"(stale info)",
}

func isPushRace(output string) bool {
	for _, m := range pushRaceMarkers {
		if strings.Contains(output, m) {
			return true
		}
	}
	return false
}

// ErrRebaseConflict: the local commit and a commit pushed by another machine
// change the same file; not retried (a real conflict).
var ErrRebaseConflict = errors.New("another machine changed the same vault files at the same time")

// CommitAndPush stages paths, commits and pushes, as one transaction:
//
//   - a push rejected because another machine pushed in between (non-fast-
//     forward, or the remote ref moved during the push: "cannot lock ref")
//     is retried: pull --rebase, push again, up to pushAttempts in all with
//     a short backoff; a rebase conflict is a real failure;
//   - on any failure the branch, index and work tree are put back to the
//     commit HEAD was on when CommitAndPush was called (rebase aborted,
//     git reset --hard): no local-only commit ("ahead 1") and no
//     modified tracked file stay behind. Files git restores come from git
//     (its own line-ending conversion), never rewritten by pqvolt.
//     Untracked files the caller wrote and that were not committed are the
//     caller's to remove (git.Checkpoint does that).
//
// The one exception is a repo with no commit yet (vault creation): there
// is nothing to reset to, so a failed first push leaves the commit for the
// next run (`join` pushes unpushed commits, see HasUnpushedCommits).
func CommitAndPush(repoPath, message string, paths ...string) (err error) {
	return CommitAndPushVerified(repoPath, message, nil, paths...)
}

// ErrRemoteChanged: what this command wrote no longer holds after the pull
// that precedes its push (CommitAndPushVerified's verify failed).
var ErrRemoteChanged = errors.New("the remote changed under this command")

// CommitAndPushVerified is CommitAndPush; verify (when not nil) runs after
// every pull that precedes a push, on the rebased work tree. When it fails,
// nothing is pushed and the commit is rolled back (review 25.4 B-M1: a
// signed write must not land under a key another machine rotated away
// meanwhile).
func CommitAndPushVerified(repoPath, message string, verify func() error, paths ...string) (err error) {
	preHead, herr := HeadCommit(repoPath)
	if herr != nil {
		preHead = "" // unborn branch
	}
	defer func() {
		if err == nil || preHead == "" {
			return
		}
		if rerr := ResetHard(repoPath, preHead); rerr != nil {
			err = fmt.Errorf("%w (rollback failed: %v)", err, rerr)
		}
	}()

	// Add specified paths first (before pull)
	if len(paths) > 0 {
		if err := Add(repoPath, paths...); err != nil {
			return fmt.Errorf("failed to add files: %w", err)
		}
	}

	// Commit locally first
	if err := Commit(repoPath, message); err != nil {
		return fmt.Errorf("failed to commit: %w", err)
	}

	for attempt := 1; ; attempt++ {
		output, perr := pullAndPush(repoPath, attempt, verify)
		if perr == nil {
			return nil
		}
		if !isPushRace(output) {
			return perr
		}
		if attempt >= pushAttempts {
			return fmt.Errorf("failed to push after %d attempts (other machines kept pushing; nothing was changed, run the command again): %w", attempt, perr)
		}
		time.Sleep(pushBackoff(attempt))
	}
}

// pullAndPush rebases the local commits onto the remote branch (if it has
// any) and pushes. output is the push's output when the push itself failed
// ("" for any other failure).
func pullAndPush(repoPath string, attempt int, verify func() error) (output string, err error) {
	// Check if there are remote branches (skip pull for empty repos)
	hasRemote, err := HasRemoteBranches(repoPath)
	if err != nil {
		return "", fmt.Errorf("failed to check remote branches: %w", err)
	}
	if hasRemote {
		if err := Pull(repoPath); err != nil {
			if c, _ := rebaseInProgress(repoPath); c {
				_ = exec.Command("git", "-C", repoPath, "rebase", "--abort").Run()
				return "", fmt.Errorf("failed to pull before push: %w: %v", ErrRebaseConflict, err)
			}
			return "", fmt.Errorf("failed to pull before push: %w", err)
		}
	}
	if verify != nil {
		if err := verify(); err != nil {
			return "", fmt.Errorf("%w: %v: nothing was pushed, run the command again", ErrRemoteChanged, err)
		}
	}
	if testHookBeforePush != nil {
		testHookBeforePush(attempt)
	}
	args := []string{"-C", repoPath, "push"}
	if !hasRemote {
		// For empty repos (no remote branches), use --set-upstream on first push
		args = append(args, "--set-upstream", "origin", "HEAD")
	}
	out, err := exec.Command("git", args...).CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("failed to push: git push failed: %w\nOutput: %s", err, string(out))
	}
	// our own push is accepted history: the mark follows it, so a later
	// rewrite of this very commit is caught too
	if head, herr := HeadCommit(repoPath); herr == nil {
		_ = MarkSeen(repoPath, head)
	}
	return "", nil
}

// rebaseInProgress reports whether a rebase stopped (e.g. on a conflict).
func rebaseInProgress(repoPath string) (bool, error) {
	for _, d := range []string{"rebase-merge", "rebase-apply"} {
		out, err := exec.Command("git", "-C", repoPath, "rev-parse", "--git-path", d).Output()
		if err != nil {
			return false, err
		}
		p := strings.TrimSpace(string(out))
		if !filepath.IsAbs(p) {
			p = filepath.Join(repoPath, p)
		}
		if _, err := os.Stat(p); err == nil {
			return true, nil
		}
	}
	return false, nil
}

// HasUnpushedCommits reports whether HEAD has commits that no origin
// remote-tracking branch contains (a commit whose push failed with an older
// pqvolt, or a first push to an empty remote that failed). False for a repo
// with no commit.
func HasUnpushedCommits(repoPath string) (bool, error) {
	if _, err := HeadCommit(repoPath); err != nil {
		return false, nil
	}
	out, err := exec.Command("git", "-C", repoPath, "rev-list", "--count", "HEAD", "--not", "--remotes=origin").CombinedOutput()
	if err != nil {
		return false, fmt.Errorf("git rev-list failed: %w\nOutput: %s", err, string(out))
	}
	return strings.TrimSpace(string(out)) != "0", nil
}

// FileHistory represents the git history of a file
type FileHistory struct {
	LastModified string // Last commit date
	ModifiedBy   string // Last commit author
}

// GetFileHistory returns the last commit date and author for a file
// Returns empty strings if the file has no git history
func GetFileHistory(repoPath, filePath string) (FileHistory, error) {
	// Check if git is available and this is a git repo
	if !IsGitAvailable() || !IsGitRepo(repoPath) {
		return FileHistory{}, nil
	}

	// Get last commit info for this file
	// Format: "2025-11-08 14:23:45|John Doe"
	cmd := exec.Command("git", "-C", repoPath, "log", "-1", "--format=%ai|%an", "--", filePath)
	output, err := cmd.CombinedOutput()
	if err != nil {
		// File probably not committed yet
		return FileHistory{}, nil
	}

	result := strings.TrimSpace(string(output))
	if result == "" {
		// No commits for this file
		return FileHistory{}, nil
	}

	// Parse the output
	parts := strings.Split(result, "|")
	if len(parts) != 2 {
		return FileHistory{}, nil
	}

	// Parse the date (format: "2025-11-08 14:23:45 -0500")
	// We'll just take the date and time part
	dateTime := strings.TrimSpace(parts[0])
	author := strings.TrimSpace(parts[1])

	// Simplify the date format (remove timezone)
	if idx := strings.LastIndex(dateTime, " "); idx > 0 {
		// Check if the last part looks like a timezone
		lastPart := dateTime[idx+1:]
		if strings.HasPrefix(lastPart, "+") || strings.HasPrefix(lastPart, "-") {
			dateTime = dateTime[:idx]
		}
	}

	return FileHistory{
		LastModified: dateTime,
		ModifiedBy:   author,
	}, nil
}

// HeadCommit returns the commit id HEAD points to.
func HeadCommit(repoPath string) (string, error) {
	cmd := exec.Command("git", "-C", repoPath, "rev-parse", "HEAD")
	output, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("git rev-parse HEAD failed: %w\nOutput: %s", err, string(output))
	}
	return strings.TrimSpace(string(output)), nil
}

// ResetHard aborts a rebase left over by a failed pull (if any) and resets
// the work tree and current branch to rev. Untracked files are left alone.
func ResetHard(repoPath, rev string) error {
	_ = exec.Command("git", "-C", repoPath, "rebase", "--abort").Run() // no rebase in progress is fine
	cmd := exec.Command("git", "-C", repoPath, "reset", "--hard", rev)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("git reset --hard failed: %w\nOutput: %s", err, string(output))
	}
	return nil
}

// Checkpoint records a repo's HEAD and its untracked files so a failed
// operation can be undone with Rollback.
type Checkpoint struct {
	repoPath  string
	Head      string
	untracked map[string]bool
}

// NewCheckpoint records HEAD and the untracked (not ignored) files of repoPath.
func NewCheckpoint(repoPath string) (*Checkpoint, error) {
	head, err := HeadCommit(repoPath)
	if err != nil {
		return nil, err
	}
	files, err := untrackedFiles(repoPath)
	if err != nil {
		return nil, err
	}
	c := &Checkpoint{repoPath: repoPath, Head: head, untracked: map[string]bool{}}
	for _, f := range files {
		c.untracked[f] = true
	}
	return c, nil
}

// Rollback resets the repo to the recorded HEAD (ResetHard) and deletes the
// untracked files created since the checkpoint: a reset only removes files
// that were staged, so new files written before a failed `git add` (e.g. a
// rotation-pending file) would otherwise stay behind. Files that were
// already untracked at the checkpoint are kept.
func (c *Checkpoint) Rollback() error {
	if err := ResetHard(c.repoPath, c.Head); err != nil {
		return err
	}
	files, err := untrackedFiles(c.repoPath)
	if err != nil {
		return err
	}
	var errs []string
	for _, f := range files {
		if c.untracked[f] {
			continue
		}
		if err := os.Remove(filepath.Join(c.repoPath, filepath.FromSlash(f))); err != nil && !os.IsNotExist(err) {
			errs = append(errs, err.Error())
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("removing new files: %s", strings.Join(errs, "; "))
	}
	return nil
}

// IsTracked reports whether path (absolute, or relative to repoPath) is a
// file in repoPath's index. False on any error.
func IsTracked(repoPath, path string) bool {
	if filepath.IsAbs(path) {
		rel, err := filepath.Rel(repoPath, path)
		if err != nil || strings.HasPrefix(rel, "..") {
			return false
		}
		path = rel
	}
	cmd := exec.Command("git", "-C", repoPath, "ls-files", "--error-unmatch", "--", filepath.ToSlash(path))
	return cmd.Run() == nil
}

// untrackedFiles lists untracked, non-ignored files, repo-relative with
// forward slashes.
func untrackedFiles(repoPath string) ([]string, error) {
	cmd := exec.Command("git", "-C", repoPath, "ls-files", "--others", "--exclude-standard", "-z")
	output, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git ls-files --others failed: %w", err)
	}
	var out []string
	for _, f := range strings.Split(string(output), "\x00") {
		if f != "" {
			out = append(out, f)
		}
	}
	return out, nil
}
