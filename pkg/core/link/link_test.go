package link

import (
	"strings"
	"testing"
)

const tok = "github_pat_11ABCDEFG0123456789_abcdefXYZ"

func TestParseValid(t *testing.T) {
	tests := []struct {
		uri, repo, token string
	}{
		{"nvolt://add?repo=https://github.com/org/repo", "https://github.com/org/repo", ""},
		{"nvolt://add?repo=https%3A%2F%2Fgithub.com%2Forg%2Frepo", "https://github.com/org/repo", ""},
		{"nvolt://add?repo=https://github.com/org/repo.git", "https://github.com/org/repo", ""},
		{"nvolt://add?repo=https://github.com/My-Org/my.repo_1", "https://github.com/My-Org/my.repo_1", ""},
		{"nvolt://add?repo=https://github.com/org/repo&token=" + tok, "https://github.com/org/repo", tok},
		{"nvolt://add?token=ghp_abc123&repo=https%3A%2F%2Fgithub.com%2Forg%2Frepo", "https://github.com/org/repo", "ghp_abc123"},
		// Surrounding whitespace from a scanner is trimmed.
		{"  nvolt://add?repo=https://github.com/org/repo\n", "https://github.com/org/repo", ""},
	}
	for _, tt := range tests {
		l, err := Parse(tt.uri)
		if err != nil {
			t.Errorf("Parse(%q): %v", tt.uri, err)
			continue
		}
		if l.Repo != tt.repo || l.Token != tt.token {
			t.Errorf("Parse(%q) = %+v, want repo %q token %q", tt.uri, l, tt.repo, tt.token)
		}
	}
}

func TestParseRejects(t *testing.T) {
	bad := []string{
		"",
		"   ",
		"nvolt://add",
		"nvolt://add?",
		"nvolt://add?repo=",
		"javascript:alert(1)",
		"javascript://add?repo=https://github.com/org/repo",
		"https://github.com/org/repo",
		"NVOLT://add?repo=https://github.com/org/repo",
		"nvolt://ADD?repo=https://github.com/org/repo",
		"nvolt://remove?repo=https://github.com/org/repo",
		"nvolt:add?repo=https://github.com/org/repo",
		"nvolt:///add?repo=https://github.com/org/repo",
		"nvolt://user@add?repo=https://github.com/org/repo",
		"nvolt://add:80?repo=https://github.com/org/repo",
		"nvolt://add/x?repo=https://github.com/org/repo",
		"nvolt://add?repo=https://github.com/org/repo#frag",
		// repo must be https://github.com/<owner>/<repo>.
		"nvolt://add?repo=http://github.com/org/repo",
		"nvolt://add?repo=https://evil.com/org/repo",
		"nvolt://add?repo=https://github.com.evil.com/org/repo",
		"nvolt://add?repo=https://GITHUB.com/org/repo",
		"nvolt://add?repo=https://user:pw@github.com/org/repo",
		"nvolt://add?repo=https%3A%2F%2Fevil%40github.com%2Forg%2Frepo",
		"nvolt://add?repo=https://github.com:443/org/repo",
		"nvolt://add?repo=https://github.com/org",
		"nvolt://add?repo=https://github.com/org/repo/extra",
		"nvolt://add?repo=https://github.com/org/repo/",
		"nvolt://add?repo=https://github.com/org/..",
		"nvolt://add?repo=https://github.com/org/.",
		"nvolt://add?repo=https://github.com/-org/repo",
		"nvolt://add?repo=https://github.com/org/re%20po",
		"nvolt://add?repo=https://github.com/org/repo%3Fx%3D1",
		"nvolt://add?repo=https://github.com/org/repo%23x",
		"nvolt://add?repo=javascript:alert(1)",
		"nvolt://add?repo=git@github.com:org/repo.git",
		"nvolt://add?repo=org/repo",
		// Parameters: no unknown, no duplicates, no empty token, sane token.
		"nvolt://add?repo=https://github.com/org/repo&x=1",
		"nvolt://add?repo=https://github.com/org/repo&repo=https://github.com/a/b",
		"nvolt://add?repo=https://github.com/org/repo&token=a&token=b",
		"nvolt://add?repo=https://github.com/org/repo&token=",
		"nvolt://add?repo=https://github.com/org/repo&token=abc%20def",
		"nvolt://add?repo=https://github.com/org/repo&token=abc;rm",
		"nvolt://add?repo=https://github.com/org/repo&token=" + strings.Repeat("a", 300),
		"nvolt://add?token=" + tok,
		"nvolt://add?repo=https://github.com/org/repo;token=x",
		"nvolt://add?repo=https://github.com/org/repo\x00",
		"nvolt://add?repo=https://github.com/org/repo\nx",
		"nvolt://add?repo=https://github.com/org/%2e%2e",
		"nvolt://add?" + strings.Repeat("a", 5000),
	}
	for _, uri := range bad {
		if l, err := Parse(uri); err == nil {
			t.Errorf("Parse(%q) = %+v, want an error", uri, l)
		}
	}
}

func TestParseErrorHidesToken(t *testing.T) {
	_, err := Parse("nvolt://add?repo=https://evil.com/a/b&token=" + tok)
	if err == nil || strings.Contains(err.Error(), tok) {
		t.Fatalf("err = %v: must fail without echoing the token", err)
	}
}

func TestNormalizeRepo(t *testing.T) {
	ok := map[string]string{
		"org/repo":                         "https://github.com/org/repo",
		" org/repo ":                       "https://github.com/org/repo",
		"org/repo.git":                     "https://github.com/org/repo",
		"https://github.com/org/repo":      "https://github.com/org/repo",
		"https://github.com/org/repo.git":  "https://github.com/org/repo",
		"https://github.com/org/repo/":     "https://github.com/org/repo",
		"https://github.com/Org-1/r.e_p-o": "https://github.com/Org-1/r.e_p-o",
	}
	for in, want := range ok {
		got, err := NormalizeRepo(in)
		if err != nil || got != want {
			t.Errorf("NormalizeRepo(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{
		"", "org", "org/repo/x", "http://github.com/org/repo", "https://gitlab.com/org/repo",
		"https://user@github.com/org/repo", "https://github.com:443/org/repo",
		"git@github.com:org/repo.git", "ssh://git@github.com/org/repo", "github.com/org/repo",
		"https://github.com/org/repo?x=1", "../repo", "org/..", "-org/repo",
	} {
		if got, err := NormalizeRepo(in); err == nil {
			t.Errorf("NormalizeRepo(%q) = %q, want an error", in, got)
		}
	}
}

func TestBuildRoundTrip(t *testing.T) {
	for _, token := range []string{"", tok, "ghp_abc123"} {
		uri, err := Build("https://github.com/org/repo", token)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(uri, "nvolt://add?repo=https%3A%2F%2Fgithub.com%2Forg%2Frepo") {
			t.Errorf("Build = %q: want the repo URL-encoded first", uri)
		}
		l, err := Parse(uri)
		if err != nil || l.Repo != "https://github.com/org/repo" || l.Token != token {
			t.Errorf("round trip %q: %+v, %v", uri, l, err)
		}
		if token == "" && strings.Contains(uri, "token") {
			t.Errorf("Build without token = %q", uri)
		}
	}
	if _, err := Build("https://evil.com/a/b", ""); err == nil {
		t.Error("Build must refuse a non-GitHub repo")
	}
	if _, err := Build("https://github.com/org/repo", "bad token"); err == nil {
		t.Error("Build must refuse a bad token")
	}
}

// vault is reserved for 1.0.25.4: parsed and returned, strict, at most once.
func TestParseVaultReserved(t *testing.T) {
	for _, uri := range []string{
		"nvolt://add?repo=https://github.com/org/repo&vault=sha256:AbC-12_x.y",
		"nvolt://add?vault=sha256%3AAbC-12_x.y&repo=https%3A%2F%2Fgithub.com%2Forg%2Frepo&token=ghp_abc",
	} {
		l, err := Parse(uri)
		if err != nil || l.Repo != "https://github.com/org/repo" || l.Vault != "sha256:AbC-12_x.y" {
			t.Errorf("Parse(%q) = %+v, %v", uri, l, err)
		}
	}
	if l, err := Parse("nvolt://add?repo=https://github.com/org/repo"); err != nil || l.Vault != "" {
		t.Errorf("no vault: %+v, %v", l, err)
	}
	for _, uri := range []string{
		"nvolt://add?repo=https://github.com/org/repo&vault=",
		"nvolt://add?repo=https://github.com/org/repo&vault=a&vault=b",
		"nvolt://add?repo=https://github.com/org/repo&vault=a%2Fb",
		"nvolt://add?repo=https://github.com/org/repo&vault=a%20b",
		"nvolt://add?repo=https://github.com/org/repo&vault=-abc",
		"nvolt://add?repo=https://github.com/org/repo&vault=" + strings.Repeat("a", 129),
		"nvolt://add?vault=abc",
	} {
		if l, err := Parse(uri); err == nil {
			t.Errorf("Parse(%q) = %+v, want an error", uri, l)
		}
	}
}

func TestEncodeVaultRoundTrip(t *testing.T) {
	in := Link{Repo: "org/repo", Token: tok, Vault: "sha256:abcDEF012"}
	uri, err := Encode(in)
	if err != nil {
		t.Fatal(err)
	}
	want := "nvolt://add?repo=https%3A%2F%2Fgithub.com%2Forg%2Frepo&vault=sha256%3AabcDEF012&token=" + tok
	if uri != want {
		t.Fatalf("Encode = %q, want %q", uri, want)
	}
	l, err := Parse(uri)
	if err != nil || l != (Link{Repo: "https://github.com/org/repo", Token: tok, Vault: in.Vault}) {
		t.Fatalf("round trip: %+v, %v", l, err)
	}
	if _, err := Encode(Link{Repo: "org/repo", Vault: "bad vault"}); err == nil {
		t.Fatal("Encode must refuse a bad vault ID")
	}
	// Build is Encode without a vault: no vault parameter appears.
	b, err := Build("org/repo", "")
	if err != nil || strings.Contains(b, "vault") {
		t.Fatalf("Build = %q, %v", b, err)
	}
}
