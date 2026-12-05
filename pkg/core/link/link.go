// Package link builds and strictly parses the nvolt onboarding URI shown as a
// QR code by `nvolt mobile link` and scanned by the mobile apps:
//
//	nvolt://add?repo=<https://github.com/<owner>/<repo>>[&token=<github token>]
//
// The CLI builds it with Build, the apps parse it with Parse (through
// pkg/mobile.ParseLink), so parsing is identical everywhere. Stdlib only.
package link

import (
	"errors"
	"net/url"
	"regexp"
	"strings"
)

// Prefix is the fixed start of every link: scheme "nvolt", host "add".
const Prefix = "nvolt://add?"

// maxLen bounds a link (a QR code holds at most ~3 KB anyway).
const maxLen = 2048

// Link is a parsed onboarding link. Repo is canonical
// ("https://github.com/<owner>/<repo>", no ".git"); Token is "" when absent.
type Link struct {
	Repo  string `json:"repo"`
	Token string `json:"token"`
}

var (
	// GitHub owners: alphanumerics and '-', not starting with '-', <= 39.
	// Repos: alphanumerics, '.', '_', '-', <= 100. Nothing else (no
	// userinfo, port, query, fragment, %-escape or extra path) can match.
	repoURL   = regexp.MustCompile(`^https://github\.com/([A-Za-z0-9][A-Za-z0-9-]{0,38})/([A-Za-z0-9._-]{1,100})$`)
	shortRepo = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9-]{0,38})/([A-Za-z0-9._-]{1,100})$`)
	// GitHub tokens (ghp_..., github_pat_...): [A-Za-z0-9_].
	tokenRE = regexp.MustCompile(`^[A-Za-z0-9_]{1,255}$`)
)

// canonical returns "https://github.com/owner/repo" for owner and name
// (".git" stripped), or an error for "." / ".." / empty names.
func canonical(owner, name string) (string, error) {
	name = strings.TrimSuffix(name, ".git")
	if name == "" || name == "." || name == ".." {
		return "", errors.New("invalid GitHub repository name")
	}
	return "https://github.com/" + owner + "/" + name, nil
}

// CheckRepo validates a strict repo URL, https://github.com/<owner>/<repo>
// with an optional ".git", and returns it canonical.
func CheckRepo(s string) (string, error) {
	m := repoURL.FindStringSubmatch(s)
	if m == nil {
		return "", errors.New("repo must be https://github.com/<owner>/<repo>")
	}
	return canonical(m[1], m[2])
}

// CheckToken validates a GitHub token's charset and length. It never echoes
// the token.
func CheckToken(t string) error {
	if !tokenRE.MatchString(t) {
		return errors.New("invalid GitHub token (expected 1-255 characters of A-Z a-z 0-9 _)")
	}
	return nil
}

// NormalizeRepo accepts "<owner>/<repo>" or an https://github.com URL (with
// optional ".git" or trailing "/") and returns the canonical repo URL. It
// refuses http://, other hosts, ssh forms, userinfo, ports and queries.
func NormalizeRepo(s string) (string, error) {
	s = strings.TrimSpace(s)
	if m := shortRepo.FindStringSubmatch(s); m != nil {
		return canonical(m[1], m[2])
	}
	if strings.HasPrefix(s, "https://github.com/") {
		s = strings.TrimSuffix(s, "/")
	}
	return CheckRepo(s)
}

// Build returns the link for repo (normalized with NormalizeRepo) and an
// optional token, with every value URL-encoded and repo first.
func Build(repo, token string) (string, error) {
	r, err := NormalizeRepo(repo)
	if err != nil {
		return "", err
	}
	s := Prefix + "repo=" + url.QueryEscape(r)
	if token != "" {
		if err := CheckToken(token); err != nil {
			return "", err
		}
		s += "&token=" + url.QueryEscape(token)
	}
	return s, nil
}

// Parse strictly parses an onboarding link. Rules: surrounding whitespace is
// trimmed; at most 2048 printable ASCII characters; it must start with
// exactly "nvolt://add?" (lowercase scheme and host, no userinfo, port, path
// or fragment); the query holds exactly one repo, at most one token and
// nothing else; repo (URL-encoded or not) must pass CheckRepo and token
// CheckToken. Errors never echo the token or the repo value.
func Parse(uri string) (Link, error) {
	uri = strings.TrimSpace(uri)
	if uri == "" {
		return Link{}, errors.New("empty link")
	}
	if len(uri) > maxLen {
		return Link{}, errors.New("link too long")
	}
	for i := 0; i < len(uri); i++ {
		if c := uri[i]; c <= ' ' || c >= 0x7f {
			return Link{}, errors.New("link contains whitespace, control or non-ASCII characters")
		}
	}
	if !strings.HasPrefix(uri, Prefix) {
		return Link{}, errors.New("not an nvolt link (want nvolt://add?repo=...)")
	}
	q := uri[len(Prefix):]
	if strings.ContainsAny(q, "#;") {
		return Link{}, errors.New("link has a fragment or ';' separator")
	}
	vals, err := url.ParseQuery(q)
	if err != nil {
		return Link{}, errors.New("malformed link query")
	}
	for k, v := range vals {
		if k != "repo" && k != "token" {
			return Link{}, errors.New("link has an unknown parameter")
		}
		if len(v) != 1 {
			return Link{}, errors.New("link repeats a parameter")
		}
	}
	rv, ok := vals["repo"]
	if !ok {
		return Link{}, errors.New("link has no repo")
	}
	repo, err := CheckRepo(rv[0])
	if err != nil {
		return Link{}, err
	}
	l := Link{Repo: repo}
	if tv, ok := vals["token"]; ok {
		if err := CheckToken(tv[0]); err != nil {
			return Link{}, err
		}
		l.Token = tv[0]
	}
	return l, nil
}
