package link

import (
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/sign"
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

// vault (a signed vault ID): parsed and returned, strict, at most once, in
// any parameter order.
func TestParseVaultParam(t *testing.T) {
	id := testVaultID(t)
	for _, uri := range []string{
		"nvolt://add?repo=https://github.com/org/repo&vault=" + id,
		"nvolt://add?vault=" + id + "&repo=https%3A%2F%2Fgithub.com%2Forg%2Frepo&token=ghp_abc",
	} {
		l, err := Parse(uri)
		if err != nil || l.Repo != "https://github.com/org/repo" || l.VaultID != id {
			t.Errorf("Parse(%q) = %+v, %v", uri, l, err)
		}
	}
	if l, err := Parse("nvolt://add?repo=https://github.com/org/repo"); err != nil || l.VaultID != "" {
		t.Errorf("no vault: %+v, %v", l, err)
	}
	for _, uri := range []string{
		"nvolt://add?repo=https://github.com/org/repo&vault=",
		"nvolt://add?repo=https://github.com/org/repo&vault=a&vault=b",
		"nvolt://add?repo=https://github.com/org/repo&vault=a%2Fb",
		"nvolt://add?repo=https://github.com/org/repo&vault=a%20b",
		"nvolt://add?repo=https://github.com/org/repo&vault=-abc",
		"nvolt://add?repo=https://github.com/org/repo&vault=" + strings.Repeat("a", 129),
		"nvolt://add?repo=https://github.com/org/repo&vault=sha256:AbC-12_x.y", // the 25.3 placeholder form
		"nvolt://add?vault=" + id,
	} {
		if l, err := Parse(uri); err == nil {
			t.Errorf("Parse(%q) = %+v, want an error", uri, l)
		}
	}
}

func TestEncodeVaultRoundTrip(t *testing.T) {
	in := Link{Repo: "org/repo", Token: tok, VaultID: testVaultID(t)}
	uri, err := Encode(in)
	if err != nil {
		t.Fatal(err)
	}
	want := "nvolt://add?repo=https%3A%2F%2Fgithub.com%2Forg%2Frepo&vault=" + in.VaultID + "&token=" + tok
	if uri != want {
		t.Fatalf("Encode = %q, want %q", uri, want)
	}
	l, err := Parse(uri)
	if err != nil || l != (Link{Repo: "https://github.com/org/repo", Token: tok, VaultID: in.VaultID}) {
		t.Fatalf("round trip: %+v, %v", l, err)
	}
	if _, err := Encode(Link{Repo: "org/repo", VaultID: "bad vault"}); err == nil {
		t.Fatal("Encode must refuse a bad vault ID")
	}
	// Build is Encode without a vault: no vault parameter appears.
	b, err := Build("org/repo", "")
	if err != nil || strings.Contains(b, "vault") {
		t.Fatalf("Build = %q, %v", b, err)
	}
}

func testVaultID(t *testing.T) string {
	t.Helper()
	seed, _ := sign.GenerateSeed()
	k, err := sign.NewKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Wipe()
	return sign.VaultID(k.Public())
}

func TestBuildWithVaultID(t *testing.T) {
	id := testVaultID(t)
	s, err := BuildWith("org/repo", id, tok)
	if err != nil {
		t.Fatal(err)
	}
	want := Prefix + "repo=https%3A%2F%2Fgithub.com%2Forg%2Frepo&vault=" + id + "&token=" + tok
	if s != want {
		t.Fatalf("BuildWith = %s\nwant %s", s, want)
	}
	l, err := Parse(s)
	if err != nil || l.VaultID != id || l.Token != tok || l.Repo != "https://github.com/org/repo" {
		t.Fatalf("round trip: %+v, %v", l, err)
	}
	if _, err := BuildWith("org/repo", "pqv1-short", ""); err == nil {
		t.Fatal("invalid vault ID accepted")
	}
	if b, _ := Build("org/repo", ""); b != Prefix+"repo=https%3A%2F%2Fgithub.com%2Forg%2Frepo" {
		t.Fatalf("Build changed: %s", b)
	}
}

func TestParseVaultID(t *testing.T) {
	id := testVaultID(t)
	base := "nvolt://add?repo=https://github.com/org/repo"
	if l, err := Parse(base + "&vault=" + id); err != nil || l.VaultID != id {
		t.Fatalf("valid: %+v, %v", l, err)
	}
	for _, bad := range []string{
		base + "&vault=" + strings.ToUpper(id),                    // charset
		base + "&vault=" + id[:len(id)-1],                         // length
		base + "&vault=" + id + "&vault=" + id,                    // repeated
		base + "&vault=",                                          // empty
		base + "&vault=" + strings.Replace(id, "pqv1", "pqv2", 1), // prefix
	} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("Parse(%q) accepted", bad)
		}
	}
}

func TestParseWithoutVaultUnchanged(t *testing.T) {
	l, err := Parse("nvolt://add?repo=https://github.com/org/repo&token=" + tok)
	if err != nil || l.VaultID != "" || l.Token != tok {
		t.Fatalf("%+v, %v", l, err)
	}
}
