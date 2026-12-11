package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/git"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
)

// Review 25.4 B-M1: another machine rotates prod (e.g. after revoking a
// machine) between this machine's pull and its push. The push must not
// land a secret under the old key: it fails, nothing is pushed, and the
// next run works under the new key.
func TestPushRacingRotationRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell hook")
	}
	f := newSignedFixture(t, true)
	mk := f.seedEnv("prod", map[string]string{"A": "1"})
	vp := f.vaultPath()
	branch := strings.TrimSpace(gitRun(t, vp, "rev-parse", "--abbrev-ref", "HEAD"))
	gitRun(t, vp, "checkout", "-q", "-b", "rot")
	f.rotateCore("prod", mk) // pushes refs/heads/rot
	gitRun(t, vp, "checkout", "-q", branch)
	hook := fmt.Sprintf("#!/bin/sh\nunset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE\nc=%q\n[ -f \"$c\" ] && exit 0\ntouch \"$c\"\ngit -C %q update-ref refs/heads/%s refs/heads/rot\n",
		filepath.Join(t.TempDir(), "once"), f.bare, branch)
	if err := os.WriteFile(filepath.Join(vp, ".git", "hooks", "pre-push"), []byte(hook), 0o755); err != nil {
		t.Fatal(err)
	}
	out, err := f.push("prod", "NEW=leaked")
	if !errors.Is(err, git.ErrRemoteChanged) {
		t.Fatalf("push across a rotation: %v\n%s", err, out)
	}
	f.gitPull()
	if _, serr := os.Stat(f.abs(f.plp("secrets/prod/NEW.enc.json"))); serr == nil {
		data, _ := os.ReadFile(f.abs(f.plp("secrets/prod/NEW.enc.json")))
		if v, oerr := vaultops.OpenSecretV3(data, mk, "app", "prod", "NEW"); oerr == nil {
			t.Fatalf("secret landed under the old key: %q", v)
		}
	}
	if ps := f.problems(); len(ps) != 0 {
		t.Fatalf("problems after the refused push: %v", ps)
	}
	// Running it again works under the new key.
	os.Remove(filepath.Join(vp, ".git", "hooks", "pre-push"))
	if out, err := f.push("prod", "NEW=fine"); err != nil {
		t.Fatalf("push again: %v\n%s", err, out)
	}
	if out, err := f.pullOut("prod"); err != nil || !strings.Contains(out, "NEW='fine'") {
		t.Fatalf("pull: %v\n%s", err, out)
	}
}
