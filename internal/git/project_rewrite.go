package git

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// Rewritten history in CLI project vaults (S0, user ruling 2026-12-11: the
// same rule as the apps and org clones). A project vault lives in the user's
// own repo and pqvolt runs no fetch, pull or push there, so the check looks
// only at what the user's git brought in: the remote-tracking ref of the
// default branch (origin/HEAD, else origin/main, else origin/master) must be
// the mark or a descendant of it. Local commits, amends, branch switches and
// rewritten feature branches are the user's business and never checked.
// Plain git never moves the mark, so following a rewrite with git does not
// accept it; `pqvolt vault accept-rewrite` does, and only moves the mark.

// projectGit runs git with English messages (some outputs are matched).
func projectGit(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANGUAGE=")
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// projectState is what the check needs; ok is false when there is nothing
// to check (not a git repo, git missing, shallow clone, no origin default
// branch fetched yet).
type projectState struct {
	top, branch, markRef, mark, head string
}

func readProjectState(dir string) (st projectState, ok bool, err error) {
	top, err := projectGit(dir, "rev-parse", "--show-toplevel")
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return st, false, nil // no git: nothing can have pulled a rewrite
		}
		if strings.Contains(top, "not a git repository") {
			return st, false, nil
		}
		return st, false, fmt.Errorf("checking the project's git history: %s", firstLineOf(top))
	}
	st.top = top
	if sh, err := projectGit(top, "rev-parse", "--is-shallow-repository"); err != nil {
		return st, false, fmt.Errorf("checking the project's git history: %s", firstLineOf(sh))
	} else if sh == "true" {
		return st, false, nil // ancestry cannot be proven (CI checkouts)
	}
	tracking := ""
	if sym, err := projectGit(top, "symbolic-ref", "-q", "refs/remotes/origin/HEAD"); err == nil && sym != "" {
		tracking = sym
	} else {
		for _, b := range []string{"main", "master"} {
			if readRef(top, "refs/remotes/origin/"+b) != "" {
				tracking = "refs/remotes/origin/" + b
				break
			}
		}
	}
	if tracking == "" {
		return st, false, nil
	}
	if st.head = readRef(top, tracking); st.head == "" {
		return st, false, nil // origin/HEAD names a branch not fetched yet
	}
	st.branch = strings.TrimPrefix(tracking, "refs/remotes/origin/")
	st.markRef = seenRefPrefix + st.branch
	st.mark = readRef(top, st.markRef)
	return st, true, nil
}

func firstLineOf(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func (st projectState) forward() bool {
	return st.mark == "" || st.mark == st.head || isAncestor(st.top, st.mark, st.head)
}

// CheckProjectHistory refuses a project repo whose default branch, as the
// user's git last fetched it, no longer contains the commit pqvolt saw
// there before. A first contact records the mark; a forward move advances it.
func CheckProjectHistory(dir string) error {
	st, ok, err := readProjectState(dir)
	if err != nil || !ok {
		return err
	}
	if !st.forward() {
		return fmt.Errorf("%w: the remote branch origin/%s no longer contains commit %s that this machine already saw (force push or reset); nothing was read. If the rewrite was intended, review and accept it with 'pqvolt vault accept-rewrite'", ErrHistoryRewritten, st.branch, shortHash(st.mark))
	}
	if st.mark == st.head {
		return nil
	}
	if out, err := projectGit(st.top, "update-ref", st.markRef, st.head); err != nil {
		return fmt.Errorf("recording the project's git history: %s", firstLineOf(out))
	}
	return nil
}

func shortHash(h string) string {
	if len(h) > 7 {
		return h[:7]
	}
	return h
}

// ProjectRewriteStatus compares the default branch's tracking ref with the
// mark without changing anything. found is false when there is nothing to
// check. LocalChanges is always 0: accepting never touches the work tree.
func ProjectRewriteStatus(dir string) (RewriteInfo, bool, error) {
	st, ok, err := readProjectState(dir)
	if err != nil || !ok {
		return RewriteInfo{}, false, err
	}
	info := RewriteInfo{Branch: st.branch, Seen: st.mark, Remote: st.head}
	if st.forward() {
		return info, true, nil
	}
	info.Rewritten = true
	log, err := gitOut(st.top, "log", "--format=%h %s", st.head+".."+st.mark)
	if err != nil {
		return info, true, err
	}
	for _, l := range strings.Split(log, "\n") {
		if l != "" {
			info.Dropped = append(info.Dropped, l)
		}
	}
	return info, true, nil
}

// ProjectAcceptRewrite moves the mark to expectRemote, refusing when the
// tracking ref has moved since the status was shown. HEAD, the index and the
// work tree are the user's and stay as they are.
func ProjectAcceptRewrite(dir, expectRemote string) error {
	st, ok, err := readProjectState(dir)
	if err != nil {
		return err
	}
	if !ok || st.head != expectRemote {
		return fmt.Errorf("the remote moved again since the status was shown; run the command again")
	}
	if out, err := projectGit(st.top, "update-ref", st.markRef, expectRemote); err != nil {
		return fmt.Errorf("recording the project's git history: %s", firstLineOf(out))
	}
	return nil
}
