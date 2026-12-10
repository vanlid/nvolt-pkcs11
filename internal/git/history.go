package git

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
)

// RemoteURL returns the URL of repoPath's "origin" remote (read-only:
// `git remote get-url origin`). A repository without that remote, or a
// directory that is not in a git repository, gives "" and no error (signed
// vaults then fall back to the vault's path as its location).
func RemoteURL(repoPath string) (string, error) {
	out, err := exec.Command("git", "-C", repoPath, "remote", "get-url", "origin").CombinedOutput()
	s := strings.TrimSpace(string(out))
	if err != nil {
		low := strings.ToLower(s)
		if strings.Contains(low, "no such remote") || strings.Contains(low, "not a git repository") {
			return "", nil
		}
		return "", fmt.Errorf("git remote get-url origin failed in %s: %w\nOutput: %s", repoPath, err, s)
	}
	return s, nil
}

// FileRevisions lists the commits of the checked-out branch that changed
// relPath ("/"-separated, relative to the repository root), newest first
// (`git log --format=%H --follow -- <relPath>`). Other branches are not
// read. A path git never saw gives none.
func FileRevisions(repoPath, relPath string) ([]string, error) {
	rel := filepath.ToSlash(relPath)
	out, err := gitOut(repoPath, "log", "--format=%H", "--follow", "--", rel)
	if err != nil {
		return nil, err
	}
	var revs []string
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			revs = append(revs, l)
		}
	}
	return revs, nil
}

// ShowFile returns relPath's content at revision rev (`git show
// <rev>:<relPath>`, relPath "/"-separated from the repository root).
func ShowFile(repoPath, rev, relPath string) ([]byte, error) {
	cmd := exec.Command("git", "-C", repoPath, "show", rev+":"+filepath.ToSlash(relPath))
	out, err := cmd.Output()
	if err != nil {
		msg := ""
		if ee, ok := err.(*exec.ExitError); ok {
			msg = strings.TrimSpace(string(ee.Stderr))
		}
		return nil, fmt.Errorf("git show %s:%s failed: %w\nOutput: %s", rev, relPath, err, msg)
	}
	return out, nil
}

// TopLevel returns the root of the git work tree that contains dir ("" and
// no error when dir is not in a git repository).
func TopLevel(dir string) (string, error) {
	out, err := exec.Command("git", "-C", dir, "rev-parse", "--show-toplevel").CombinedOutput()
	s := strings.TrimSpace(string(out))
	if err != nil {
		if strings.Contains(strings.ToLower(s), "not a git repository") {
			return "", nil
		}
		return "", fmt.Errorf("git rev-parse --show-toplevel failed in %s: %w\nOutput: %s", dir, err, s)
	}
	return s, nil
}

// TreeFiles lists the files under relDir ("/"-separated, from the
// repository root) at revision rev (names relative to the root).
func TreeFiles(repoPath, rev, relDir string) ([]string, error) {
	out, err := gitOut(repoPath, "ls-tree", "-r", "--name-only", rev, "--", filepath.ToSlash(relDir))
	if err != nil {
		return nil, err
	}
	var files []string
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			files = append(files, l)
		}
	}
	return files, nil
}
