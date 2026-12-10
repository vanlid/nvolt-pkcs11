package git

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// ErrHistoryRewritten: the remote branch no longer contains what this clone
// already pulled (force push, reset, rewind).
var ErrHistoryRewritten = errors.New("history rewritten")

const seenRefPrefix = "refs/pqvolt/remote-seen/"

func gitOut(repoPath string, args ...string) (string, error) {
	out, err := exec.Command("git", append([]string{"-C", repoPath}, args...)...).CombinedOutput()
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
	out, err := exec.Command("git", "-C", repoPath, "rev-parse", "-q", "--verify", ref+"^{commit}").Output()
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

// FetchChecked fetches and requires the new remote head to be the mark (the
// last remote head this clone accepted) or a descendant of it. A clone
// without a mark takes it from the upstream ref as it was before the fetch.
// It returns the new remote head and does not move the mark.
func FetchChecked(repoPath string) (string, error) {
	branch, markRef, err := seenBranch(repoPath)
	if err != nil {
		return "", err
	}
	upstream, err := gitOut(repoPath, "rev-parse", "--symbolic-full-name", "@{u}")
	if err != nil {
		return "", err
	}
	mark := readRef(repoPath, markRef)
	if mark == "" {
		if mark = readRef(repoPath, upstream); mark != "" {
			if _, err := gitOut(repoPath, "update-ref", markRef, mark); err != nil {
				return "", err
			}
		}
	}
	if _, err := gitOut(repoPath, "fetch", "-q"); err != nil {
		return "", fmt.Errorf("git fetch failed: %w", err)
	}
	head, err := gitOut(repoPath, "rev-parse", "--verify", upstream+"^{commit}")
	if err != nil {
		return "", err
	}
	if mark == "" || mark == head {
		return head, nil
	}
	if err := exec.Command("git", "-C", repoPath, "merge-base", "--is-ancestor", mark, head).Run(); err != nil {
		short := mark
		if len(short) > 7 {
			short = short[:7]
		}
		return "", fmt.Errorf("%w: the remote branch %s no longer contains commit %s that this machine already pulled (force push or reset); nothing was pulled. If the rewrite was intended, review and accept it with 'pqvolt vault accept-rewrite'", ErrHistoryRewritten, branch, short)
	}
	return head, nil
}
