package mobile

import (
	"os"
	"testing"

	"github.com/iluxav/nvolt/internal/mobiletest"
)

// refuseLocal turns the test-only file:// allowance off for one test.
func refuseLocal(t *testing.T) {
	t.Helper()
	mobiletest.AllowLocalRepos(false)
	t.Cleanup(func() { mobiletest.AllowLocalRepos(true) })
}

// rc2 decision: the apps accept GitHub repos only (the single token is only
// sent to github.com, so other hosts could never authenticate).
func TestCheckRepoURLGitHubOnly(t *testing.T) {
	refuseLocal(t)
	accepted := map[string]string{
		"https://github.com/a/b":          "https://github.com/a/b",
		"https://github.com/a/b.git":      "https://github.com/a/b",
		"https://github.com/a/b/":         "https://github.com/a/b",
		"https://GitHub.com/a/b":          "https://github.com/a/b",
		"HTTPS://GITHUB.COM/Acme/Vault":   "https://github.com/Acme/Vault",
		"acme/vault":                      "https://github.com/acme/vault",
		"https://github.com/my-org/x.y_z": "https://github.com/my-org/x.y_z",
	}
	for in, want := range accepted {
		got, err := checkRepoURL(in)
		if err != nil || got != want {
			t.Errorf("checkRepoURL(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	refused := []string{
		"https://gitlab.com/a/b",
		"https://bitbucket.org/a/b",
		"https://evil.example/a/b",
		"https://github.com.evil.example/a/b",
		"https://evilgithub.com/a/b",
		"https://www.github.com/a/b",
		"https://github.com@evil.example/a/b",
		"https://user@github.com/a/b",
		"https://x-access-token:t@github.com/a/b",
		"https://github.com:443/a/b",
		"https://github.com:8443/a/b",
		"http://github.com/a/b",
		"ssh://git@github.com/a/b.git",
		"git@github.com:a/b.git",
		"git://github.com/a/b",
		"file:///tmp/a/b",
		"file://github.com/a/b",
		"/tmp/a/b",
		"https://github.com/a",
		"https://github.com/a/b/c",
		"https://github.com/a/b?x=1",
		"https://github.com/a/b#frag",
		"https://github.com/a/%2e%2e",
		"https://github.com/a/..",
		"https://github.com/-a/b",
		"github.com/a/b",
		"https://github.com/",
	}
	for _, in := range refused {
		if got, err := checkRepoURL(in); err == nil {
			t.Errorf("checkRepoURL(%q) accepted as %q", in, got)
		} else if err.Error() != errGitHubOnlyText {
			t.Errorf("checkRepoURL(%q) error %q, want the GitHub-only text", in, err)
		}
	}
}

// A refused URL leaves the data directory untouched: no clone, no repos/ dir,
// no repos.json.
func TestAddRepoRefusalTouchesNothing(t *testing.T) {
	refuseLocal(t)
	dir := t.TempDir()
	c := NewClient(dir, "tok")
	for _, u := range []string{"https://gitlab.com/a/b", "https://github.com@evil.example/a/b", "file:///tmp/x/owner/vault.git", "git@github.com:a/b.git", "http://github.com/a/b"} {
		_, err := c.AddRepo(u)
		if err == nil || err.Error() != errGitHubOnlyText {
			t.Fatalf("AddRepo(%q) = %v, want the GitHub-only error", u, err)
		}
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 0 {
		t.Fatalf("refused AddRepo wrote %d entries, first %q", len(ents), ents[0].Name())
	}
}

// Host-side tests may use file:// only after mobiletest.AllowLocalRepos.
func TestLocalReposNeedTheTestAllowance(t *testing.T) {
	refuseLocal(t)
	if _, err := checkRepoURL("file:///tmp/x/owner/vault.git"); err == nil {
		t.Fatal("file:// accepted without the test allowance")
	}
	mobiletest.AllowLocalRepos(true)
	if _, err := checkRepoURL("file:///tmp/x/owner/vault.git"); err != nil {
		t.Fatal(err)
	}
	if _, err := checkRepoURL("https://gitlab.com/a/b"); err == nil {
		t.Fatal("the test allowance must not open other hosts")
	}
}
