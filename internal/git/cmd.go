package git

import (
	"os"
	"os/exec"
	"strings"
)

// gitCmd is exec.Command("git", args...) with the messages in English
// (LC_ALL=C, LANGUAGE unset): pqvolt matches a few of git's texts ("no such
// remote", "nothing to commit", push races), which a translated git would
// otherwise word differently (review 25.4 B-M5). GIT_DIR, GIT_WORK_TREE and
// GIT_INDEX_FILE are dropped: every call names its repository with -C, so a
// pqvolt run from inside a git hook never acts on the hook's repository.
func gitCmd(args ...string) *exec.Cmd {
	cmd := exec.Command("git", args...)
	cmd.Env = gitEnv(os.Environ())
	return cmd
}

func gitEnv(env []string) []string {
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		switch k {
		case "LC_ALL", "LANGUAGE", "LANG", "LC_MESSAGES", "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE":
			continue
		}
		out = append(out, kv)
	}
	return append(out, "LC_ALL=C")
}
