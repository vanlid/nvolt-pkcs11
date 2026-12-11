package mobile

import (
	"os"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/mobiletest"
)

// refuseLocal turns the test-only file:// allowance off for one test.
func refuseLocal(t *testing.T) {
	t.Helper()
	mobiletest.AllowLocalRepos(false)
	t.Cleanup(func() { mobiletest.AllowLocalRepos(true) })
}

// GitHub URLs keep exactly the rc2 rules (the forms of link.NormalizeRepo,
// stored canonical); other hosts are accepted over https only, strictly
// (25.3 "other git hosts in the apps").
func TestCheckRepoURL(t *testing.T) {
	refuseLocal(t)
	accepted := map[string]string{
		// GitHub: unchanged from rc2
		"https://github.com/a/b":          "https://github.com/a/b",
		"https://github.com/a/b.git":      "https://github.com/a/b",
		"https://github.com/a/b/":         "https://github.com/a/b",
		"https://GitHub.com/a/b":          "https://github.com/a/b",
		"HTTPS://GITHUB.COM/Acme/Vault":   "https://github.com/Acme/Vault",
		"acme/vault":                      "https://github.com/acme/vault",
		"https://github.com/my-org/x.y_z": "https://github.com/my-org/x.y_z",
		// other hosts: host lowercased, :443 dropped, trailing "/" dropped,
		// the path kept as typed (".git" too: some servers need it)
		"https://gitlab.com/a/b":                      "https://gitlab.com/a/b",
		"https://GitLab.com/Group/Sub/Vault.git":      "https://gitlab.com/Group/Sub/Vault.git",
		"https://gitlab.com:443/a/b/":                 "https://gitlab.com/a/b",
		"https://codeberg.org/a/b.git":                "https://codeberg.org/a/b.git",
		"https://bitbucket.org/ws/vault":              "https://bitbucket.org/ws/vault",
		"https://git.example.com:8443/team/vault.git": "https://git.example.com:8443/team/vault.git",
		"https://gitea.home.lan/a/b":                  "https://gitea.home.lan/a/b",
		"https://evilgithub.com/a/b":                  "https://evilgithub.com/a/b",
		"https://github.mycompany.com/a/b":            "https://github.mycompany.com/a/b",
	}
	for in, want := range accepted {
		got, err := checkRepoURL(in)
		if err != nil || got != want {
			t.Errorf("checkRepoURL(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	refused := []string{
		// GitHub forms refused in rc2 stay refused
		"https://www.github.com/a/b",
		"https://api.github.com/a/b",
		"https://github.com.evil.example/a/b",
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
		// other hosts
		"http://gitlab.com/a/b",
		"HTTP://gitea.example.com/a/b",
		"https://oauth2:glpat-x@gitlab.com/a/b",
		"https://gitlab.com@evil.example/a/b",
		"https://gitlab.com.evil.example/a/b",
		"https://codeberg.org.evil.example/a/b",
		"https://bitbucket.org.evil.example/a/b",
		"https://gitlab.com/a",
		"https://gitlab.com/",
		"https://gitlab.com",
		"https://gitlab.com/a/b?private_token=x",
		"https://gitlab.com/a/b#x",
		"https://gitlab.com/a/%62",
		"https://gitlab.com/a/../b",
		"https://gitlab.com/a/./b",
		"https://gitlab.com/a//b",
		"https://gitlab.com/a/.hidden",
		"https://gitlab.com/a/b\\c",
		"https://gitlab.com/a/b c",
		"https://gitlab.com/a/.git",
		"https://gitlab.com./a/b",
		"https://GITLAB.COM:0/a/b",
		"https://gitlab.com:65536/a/b",
		"https://gitlab.com:08443/a/b",
		"https://gitlab.com:/a/b",
		"https://gitlab.com:x/a/b",
		"https://localhost/a/b",
		"https://gitea/a/b",
		"https://127.0.0.1/a/b",
		"https://10.0.0.5:3000/a/b",
		"https://[::1]/a/b",
		"https://xn--gthub-zsa.com/a/b",
		"https://gíthub.com/a/b",
		"https://-bad.example.com/a/b",
		"https://bad-.example.com/a/b",
		"https://bad_host.example.com/a/b",
		"ssh://git@gitlab.com/a/b.git",
		"git@gitlab.com:a/b.git",
		"ftp://gitlab.com/a/b",
		"https:/gitlab.com/a/b",
		"https://",
	}
	for _, in := range refused {
		if got, err := checkRepoURL(in); err == nil {
			t.Errorf("checkRepoURL(%q) accepted as %q", in, got)
		}
	}
}

// Refusals name the reason, never echo a token typed into the URL.
func TestCheckRepoURLErrors(t *testing.T) {
	refuseLocal(t)
	cases := map[string]string{
		"http://gitlab.com/a/b":                      "https://",
		"https://oauth2:glpat-SECRET@gitlab.com/a/b": "user name or password",
		"https://127.0.0.1/a/b":                      "host name",
		"https://xn--gthub-zsa.com/a/b":              "internationalized",
		"https://github.com.evil.example/a/b":        "github.com",
		"https://www.github.com/a/b":                 "github.com",
		"https://gitlab.com/a":                       "<owner>/<repo>",
		"https://github.com/a/b/c":                   "https://github.com/<owner>/<repo>",
	}
	for in, want := range cases {
		_, err := checkRepoURL(in)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("checkRepoURL(%q) error %v, want it to mention %q", in, err, want)
		}
		if err != nil && strings.Contains(err.Error(), "SECRET") {
			t.Errorf("checkRepoURL(%q) error echoes the token: %v", in, err)
		}
	}
}

func TestRepoURLInfo(t *testing.T) {
	refuseLocal(t)
	got, err := RepoURLInfo(" https://GitLab.com:443/g/sub/v.git ")
	if err != nil {
		t.Fatal(err)
	}
	want := `{"url":"https://gitlab.com/g/sub/v.git","host":"gitlab.com","github":false,"username":"oauth2"}`
	if got != want {
		t.Fatalf("RepoURLInfo = %s, want %s", got, want)
	}
	got, err = RepoURLInfo("acme/vault")
	if err != nil {
		t.Fatal(err)
	}
	want = `{"url":"https://github.com/acme/vault","host":"github.com","github":true,"username":"x-access-token"}`
	if got != want {
		t.Fatalf("RepoURLInfo = %s, want %s", got, want)
	}
	if _, err := RepoURLInfo("http://gitlab.com/a/b"); err == nil {
		t.Fatal("http:// accepted")
	}
}

// A refused URL leaves the data directory untouched: no clone, no repos/ dir,
// no repos.json.
func TestAddRepoRefusalTouchesNothing(t *testing.T) {
	refuseLocal(t)
	dir := t.TempDir()
	c := NewClient(dir, "tok")
	for _, u := range []string{"http://gitlab.com/a/b", "https://github.com@evil.example/a/b", "file:///tmp/x/owner/vault.git",
		"git@github.com:a/b.git", "http://github.com/a/b", "https://127.0.0.1/a/b", "https://www.github.com/a/b"} {
		if _, err := c.AddRepo(u); err == nil {
			t.Fatalf("AddRepo(%q) accepted", u)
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
	if _, err := checkRepoURL("http://gitlab.com/a/b"); err == nil {
		t.Fatal("the test allowance must not open http://")
	}
}

func TestNormalizeHost(t *testing.T) {
	ok := map[string]string{
		"gitlab.com":            "gitlab.com",
		"GitLab.COM":            "gitlab.com",
		"gitlab.com:443":        "gitlab.com",
		"git.example.com:8443":  "git.example.com:8443",
		" codeberg.org ":        "codeberg.org",
		"github.com":            "github.com",
		"gitea.home.lan:3000":   "gitea.home.lan:3000",
		"a-b.c-d.example.co.uk": "a-b.c-d.example.co.uk",
	}
	for in, want := range ok {
		got, err := NormalizeHost(in)
		if err != nil || got != want {
			t.Errorf("NormalizeHost(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "gitlab", "localhost", "1.2.3.4", "[::1]", "gitlab.com.", "user@gitlab.com",
		"https://gitlab.com", "gitlab.com/a", "gitlab.com:0", "gitlab.com:99999", "xn--bcher-kva.example",
		"bücher.example", "a..b", "-a.com", "a_b.com", "gitlab.com:443:1", strings.Repeat("a", 64) + ".com"} {
		if got, err := NormalizeHost(in); err == nil {
			t.Errorf("NormalizeHost(%q) accepted as %q", in, got)
		}
	}
}

func TestDefaultTokenUsername(t *testing.T) {
	for host, want := range map[string]string{
		"github.com":       "x-access-token",
		"gitlab.com":       "oauth2",
		"bitbucket.org":    "x-token-auth",
		"codeberg.org":     "oauth2",
		"git.example.com":  "oauth2",
		"gitlab.corp:8443": "oauth2",
	} {
		if got := DefaultTokenUsername(host); got != want {
			t.Errorf("DefaultTokenUsername(%q) = %q, want %q", host, got, want)
		}
	}
}
