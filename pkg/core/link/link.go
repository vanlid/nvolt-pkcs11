// Package link builds and strictly parses the nvolt onboarding URI shown as a
// QR code by `nvolt mobile link` and scanned by the mobile apps:
//
//	nvolt://add?repo=<https://github.com/<owner>/<repo>>[&vault=<vault ID>][&token=<github token>]
//
// The CLI and the apps' "Show QR" build it with Build/Encode (the apps
// through pkg/mobile.BuildLink), the apps parse it with Parse (through
// pkg/mobile.ParseLink), so building and parsing are identical everywhere.
//
// The vault parameter (release 1.0.25.4) carries a signed vault's ID
// (sign.VaultID, checked with sign.CheckVaultID), which the app pins from the
// QR code, never from the repo. App builds before 1.0.25.3 refuse a link
// with it (unknown parameter: fail closed); 1.0.25.3 builds parse it (it was
// reserved there) without acting on it. BuildWith is Encode with a vault ID.
//
// The machine QR (nvolt://machine?..., machine.go) lives here too, so the CLI
// and the apps share one builder and one parser for both payloads. Stdlib
// and pkg/core only (hybrid for the machine code, machineid for the ID rule,
// sign for the vault ID).
package link

import (
	"errors"
	"net/url"
	"regexp"
	"strings"

	"github.com/iluxav/nvolt/pkg/core/sign"
)

// Prefix is the fixed start of every link: scheme "nvolt", host "add".
const Prefix = "nvolt://add?"

// maxLen bounds a link (a QR code holds at most ~3 KB anyway).
const maxLen = 2048

// Link is a parsed onboarding link. Repo is canonical
// ("https://github.com/<owner>/<repo>", no ".git"); Token is "" when absent.
// VaultID is a signed vault's ID ("" when absent).
type Link struct {
	Repo    string `json:"repo"`
	Token   string `json:"token"`
	VaultID string `json:"vault_id"`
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

// CheckVault validates a signed vault ID (exactly the form sign.VaultID
// produces) for the repo link and the machine QR. It never echoes the ID.
func CheckVault(v string) error {
	if sign.CheckVaultID(v) != nil {
		return errors.New("invalid vault ID")
	}
	return nil
}

// Build returns the link for repo (normalized with NormalizeRepo) and an
// optional token, with every value URL-encoded and repo first. It is
// Encode(Link{Repo: repo, Token: token}).
func Build(repo, token string) (string, error) {
	return Encode(Link{Repo: repo, Token: token})
}

// BuildWith is Build with an optional signed vault ID (CheckVault), in the
// order repo, vault, token: Encode(Link{Repo: repo, VaultID: vaultID, Token: token}).
func BuildWith(repo, vaultID, token string) (string, error) {
	return Encode(Link{Repo: repo, VaultID: vaultID, Token: token})
}

// Encode returns the link for l: repo (normalized with NormalizeRepo) first,
// then vault and token when set, every value URL-encoded. It is the one
// builder behind `pqvolt mobile link` and the apps' "Show QR"; Parse(Encode(l))
// returns l with the repo canonical.
func Encode(l Link) (string, error) {
	r, err := NormalizeRepo(l.Repo)
	if err != nil {
		return "", err
	}
	s := Prefix + "repo=" + url.QueryEscape(r)
	if l.VaultID != "" {
		if err := CheckVault(l.VaultID); err != nil {
			return "", err
		}
		s += "&vault=" + url.QueryEscape(l.VaultID)
	}
	if l.Token != "" {
		if err := CheckToken(l.Token); err != nil {
			return "", err
		}
		s += "&token=" + url.QueryEscape(l.Token)
	}
	return s, nil
}

// Parse strictly parses an onboarding link. Rules: surrounding whitespace is
// trimmed; at most 2048 printable ASCII characters; it must start with
// exactly "nvolt://add?" (lowercase scheme and host, no userinfo, port, path
// or fragment); the query holds exactly one repo, at most one token and
// at most one vault and nothing else; repo (URL-encoded or not) must pass
// CheckRepo, vault CheckVault (sign.CheckVaultID) and token CheckToken.
// Errors never echo the token or the repo value.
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
	if strings.HasPrefix(uri, MachinePrefix) {
		return Link{}, errors.New("this is a machine QR (use Approve by scan on the Grant screen), not a repo link")
	}
	if !strings.HasPrefix(uri, Prefix) {
		return Link{}, errors.New("not a pqvolt link (want nvolt://add?repo=...)")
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
		if k != "repo" && k != "token" && k != "vault" {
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
	if vv, ok := vals["vault"]; ok {
		if err := CheckVault(vv[0]); err != nil {
			return Link{}, errors.New("link has an invalid vault ID")
		}
		l.VaultID = vv[0]
	}
	return l, nil
}
