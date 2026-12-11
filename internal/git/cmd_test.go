package git

import (
	"strings"
	"testing"
)

// Review 25.4 B-M5: git runs with English messages whatever the user's
// locale, and without a hook's GIT_DIR.
func TestGitEnvEnglishNoGitDir(t *testing.T) {
	env := gitEnv([]string{"LANG=de_DE.UTF-8", "LC_ALL=de_DE.UTF-8", "LANGUAGE=de", "GIT_DIR=/x/.git", "GIT_WORK_TREE=/x", "GIT_INDEX_FILE=/x/i", "HOME=/h", "GIT_CONFIG_GLOBAL=/g"})
	got := strings.Join(env, " ")
	for _, never := range []string{"de_DE", "LANGUAGE", "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"} {
		if strings.Contains(got, never) {
			t.Fatalf("%s kept: %s", never, got)
		}
	}
	for _, want := range []string{"LC_ALL=C", "HOME=/h", "GIT_CONFIG_GLOBAL=/g"} {
		if !strings.Contains(got, want) {
			t.Fatalf("%s missing: %s", want, got)
		}
	}
}

func TestRemoteURLTranslatedGit(t *testing.T) {
	t.Setenv("LANG", "de_DE.UTF-8")
	t.Setenv("LC_ALL", "de_DE.UTF-8")
	t.Setenv("LANGUAGE", "de")
	dir := t.TempDir()
	if u, err := RemoteURL(dir); err != nil || u != "" {
		t.Fatalf("outside a repo: %q %v", u, err)
	}
	run(t, dir, "init", "-q")
	if u, err := RemoteURL(dir); err != nil || u != "" {
		t.Fatalf("no origin: %q %v", u, err)
	}
	if top, err := TopLevel(t.TempDir()); err != nil || top != "" {
		t.Fatalf("toplevel outside a repo: %q %v", top, err)
	}
}
