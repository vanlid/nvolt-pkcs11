package git

import (
	"errors"
	"fmt"
	"strings"
)

// ErrHistoryRewritten: the remote branch no longer contains what this clone
// already pulled (force push, reset, rewind).
var ErrHistoryRewritten = errors.New("history rewritten")

const seenRefPrefix = "refs/pqvolt/remote-seen/"

func gitOut(repoPath string, args ...string) (string, error) {
	out, err := gitCmd(append([]string{"-C", repoPath}, args...)...).CombinedOutput()
	s := strings.TrimSpace(string(out))
	if err != nil {
		return s, fmt.Errorf("git %s failed: %w\nOutput: %s", strings.Join(args, " "), err, s)
	}
	return s, nil
}

// seenBranch returns the local branch short name and the mark ref name.
func seenBranch(repoPath string) (branch, ref string, err error) {
	branch, err = gitOut(repoPath, "symbolic-ref", "--short", "HEAD")
	if err != nil {
		return "", "", err
	}
	return branch, seenRefPrefix + branch, nil
}

// readRef returns the hash a ref points to, "" when it does not exist.
func readRef(repoPath, ref string) string {
	out, err := gitCmd("-C", repoPath, "rev-parse", "-q", "--verify", ref+"^{commit}").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// MarkSeen records hash as the remote head this clone accepted.
func MarkSeen(repoPath, hash string) error {
	_, ref, err := seenBranch(repoPath)
	if err != nil {
		return err
	}
	_, err = gitOut(repoPath, "update-ref", ref, hash)
	return err
}

// markAndFetch initializes a missing mark from the upstream ref as it was
// before the fetch, fetches, and returns the branch, the upstream ref name,
// the mark ("" when none) and the new remote head.
func markAndFetch(repoPath string) (branch, upstream, mark, head string, err error) {
	branch, markRef, err := seenBranch(repoPath)
	if err != nil {
		return
	}
	if upstream, err = gitOut(repoPath, "rev-parse", "--symbolic-full-name", "@{u}"); err != nil {
		return
	}
	mark = readRef(repoPath, markRef)
	if mark == "" {
		if mark = readRef(repoPath, upstream); mark != "" {
			if _, err = gitOut(repoPath, "update-ref", markRef, mark); err != nil {
				return
			}
		}
	}
	if _, err = gitOut(repoPath, "fetch", "-q"); err != nil {
		err = fmt.Errorf("git fetch failed: %w", err)
		return
	}
	head, err = gitOut(repoPath, "rev-parse", "--verify", upstream+"^{commit}")
	return
}

func isAncestor(repoPath, a, b string) bool {
	return gitCmd("-C", repoPath, "merge-base", "--is-ancestor", a, b).Run() == nil
}

// FetchChecked fetches and requires the new remote head to be the mark (the
// last remote head this clone accepted) or a descendant of it. A clone
// without a mark takes it from the upstream ref as it was before the fetch.
// It returns the new remote head and does not move the mark.
func FetchChecked(repoPath string) (string, error) {
	branch, _, mark, head, err := markAndFetch(repoPath)
	if err != nil {
		return "", err
	}
	if mark == "" || mark == head || isAncestor(repoPath, mark, head) {
		return head, nil
	}
	short := mark
	if len(short) > 7 {
		short = short[:7]
	}
	return "", fmt.Errorf("%w: the remote branch %s no longer contains commit %s that this machine already pulled (force push or reset); nothing was pulled. If the rewrite was intended, review and accept it with 'pqvolt vault accept-rewrite'", ErrHistoryRewritten, branch, short)
}

// RewriteInfo describes a (possible) rewrite of the remote history.
type RewriteInfo struct {
	Rewritten    bool
	Branch       string
	Seen, Remote string
	Dropped      []string // "<hash> <subject>" of commits this machine had and the remote no longer has
	LocalChanges int      // changed files in the work tree plus files in unpushed commits
}

// RewriteStatus fetches (unchecked) and compares the remote head with the
// mark. No state changes except the fetch.
func RewriteStatus(repoPath string) (RewriteInfo, error) {
	branch, _, mark, head, err := markAndFetch(repoPath)
	if err != nil {
		return RewriteInfo{}, err
	}
	info := RewriteInfo{Branch: branch, Seen: mark, Remote: head}
	if mark == "" || mark == head || isAncestor(repoPath, mark, head) {
		return info, nil
	}
	info.Rewritten = true
	log, err := gitOut(repoPath, "log", "--format=%h %s", head+".."+mark)
	if err != nil {
		return info, err
	}
	for _, l := range strings.Split(log, "\n") {
		if l != "" {
			info.Dropped = append(info.Dropped, l)
		}
	}
	files := map[string]bool{}
	st, err := gitCmd("-C", repoPath, "status", "--porcelain", "-z", "--untracked-files=all", "--no-renames").Output()
	if err != nil {
		return info, fmt.Errorf("git status failed: %w", err)
	}
	for _, e := range strings.Split(string(st), "\x00") {
		if len(e) > 3 {
			files[e[3:]] = true
		}
	}
	// files in commits this clone has and the remote did not (three dots:
	// since the merge base, so a HEAD behind the mark counts nothing)
	if d, err := gitOut(repoPath, "diff", "--name-only", "--no-renames", mark+"...HEAD"); err == nil {
		for _, f := range strings.Split(d, "\n") {
			if f != "" {
				files[f] = true
			}
		}
	}
	info.LocalChanges = len(files)
	return info, nil
}

// AcceptRewrite follows the rewritten history: refuses when the remote head
// is no longer expectRemote, else hard-resets to it (local unpushed changes
// are discarded), removes untracked files and moves the mark.
func AcceptRewrite(repoPath, expectRemote string) error {
	_, _, _, head, err := markAndFetch(repoPath)
	if err != nil {
		return err
	}
	if head != expectRemote {
		return fmt.Errorf("the remote moved again since the status was shown; run the command again")
	}
	// Refuse links before the work tree moves (review rc1 M9).
	if err := CheckTreeNoLinks(repoPath, expectRemote); err != nil {
		return err
	}
	if err := ResetHard(repoPath, expectRemote); err != nil {
		return err
	}
	// keep an interrupted rotation's staged files: its recovery needs them
	// (review 25.4 B-L6)
	if _, err := gitOut(repoPath, "clean", "-fdq", "-e", "*.rotate-tmp"); err != nil {
		return err
	}
	if err := CheckNoLinks(repoPath); err != nil {
		return err
	}
	return MarkSeen(repoPath, expectRemote)
}
