package mobile

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/go-git/go-git/v5/plumbing/transport"

	"github.com/iluxav/nvolt/internal/mobiletest"
	"github.com/iluxav/nvolt/pkg/core/link"
)

// Git hosts (25.3 "other git hosts in the apps"). GitHub keeps the rc2 rules
// exactly: the forms of link.NormalizeRepo, the token from NewClient,
// username x-access-token. Any other host is accepted over https only, with
// a strict host name, and gets a token only when the app stored one for that
// exact host (SetHostToken): tokens never cross hosts, never go over http://,
// and go-git never carries them through a redirect to another origin
// (hostAuth is bound to its host on top of go-git's own stripping).

const githubHost = "github.com"

// knownHosts are refused as a prefix of a longer host name
// ("gitlab.com.evil.example"), so a look-alike never passes as the real one.
var knownHosts = []string{"github.com", "gitlab.com", "bitbucket.org", "codeberg.org"}

// DefaultTokenUsername is the HTTPS user name sent with a token for host when
// the user gives none: GitHub "x-access-token", Bitbucket Cloud
// "x-token-auth" (repository/workspace access tokens), everything else
// "oauth2" (GitLab needs it for OAuth tokens and takes any name for personal
// access tokens; Gitea/Forgejo/Codeberg take any name with a token as the
// password). Accounts that need their real user name (Bitbucket API tokens,
// some self-hosted setups) set it explicitly.
func DefaultTokenUsername(host string) string {
	switch host {
	case githubHost:
		return "x-access-token"
	case "bitbucket.org":
		return "x-token-auth"
	}
	return "oauth2"
}

const repoURLHint = "use https://<host>/<owner>/<repo>, for example https://github.com/<owner>/<repo> or https://gitlab.com/<group>/<repo>"

func repoURLError(reason string) error {
	return fmt.Errorf("invalid repo URL: %s; %s", reason, repoURLHint)
}

var hostLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// NormalizeHost returns the canonical form of a git host name, as tokens are
// stored and matched: lower case, ":443" dropped, another port kept
// ("git.example.com:8443"). Refused: userinfo, schemes or paths, IP
// literals, single-label names (localhost), trailing dots, non-ASCII and
// punycode (xn--) names (look-alikes), and invalid ports.
func NormalizeHost(host string) (string, error) {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return "", errors.New("empty host name")
	}
	if strings.ContainsAny(h, "@/\\?#%[] \t") || strings.Contains(h, "://") {
		return "", fmt.Errorf("%q is not a host name (give only the host, e.g. gitlab.com)", host)
	}
	name, port := h, ""
	if i := strings.IndexByte(h, ':'); i >= 0 {
		name, port = h[:i], h[i+1:]
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return "", fmt.Errorf("invalid port in host %q", host)
		}
	}
	for _, r := range name {
		if r > 0x7f {
			return "", fmt.Errorf("internationalized host names are not supported (%q); use the plain ASCII name", host)
		}
	}
	if len(name) > 253 {
		return "", fmt.Errorf("host name too long")
	}
	labels := strings.Split(name, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("%q is not a public host name (IP addresses and single-word host names are not supported)", host)
	}
	for _, l := range labels {
		if strings.HasPrefix(l, "xn--") {
			return "", fmt.Errorf("internationalized host names are not supported (%q); use the plain ASCII name", host)
		}
		if !hostLabel.MatchString(l) {
			return "", fmt.Errorf("%q is not a valid host name", host)
		}
	}
	if tld := labels[len(labels)-1]; strings.Trim(tld, "0123456789") == "" {
		return "", fmt.Errorf("%q is not a public host name (IP addresses and single-word host names are not supported)", host)
	}
	for _, k := range knownHosts {
		if name != k && (strings.HasPrefix(name, k+".") || (k == githubHost && strings.HasSuffix(name, "."+k))) {
			return "", fmt.Errorf("%q is not %s; check the host name", host, k)
		}
	}
	if port == "443" || port == "" {
		return name, nil
	}
	return name + ":" + port, nil
}

// isGitHub: github.com on any port (only the plain form is ever accepted).
func isGitHub(host string) bool {
	return host == githubHost || strings.HasPrefix(host, githubHost+":")
}

var pathSegment = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*$`)

// repoURL is a checked repo URL.
type repoURL struct {
	URL    string `json:"url"`  // canonical, stored by AddRepo
	Host   string `json:"host"` // NormalizeHost form: the token key
	GitHub bool   `json:"github"`
	// Username is DefaultTokenUsername(Host).
	Username string `json:"username"`
}

// parseRepoURL checks raw (already trimmed) as AddRepo does.
func parseRepoURL(raw string) (repoURL, error) {
	if raw == "" {
		return repoURL{}, errors.New("empty repo URL")
	}
	for _, r := range raw {
		if r <= ' ' || r == 0x7f {
			return repoURL{}, repoURLError("spaces and control characters are not allowed")
		}
	}
	i := strings.Index(raw, "://")
	if i < 0 {
		// only the GitHub "<owner>/<repo>" shorthand has no scheme
		canon, err := link.NormalizeRepo(raw)
		if err != nil {
			return repoURL{}, repoURLError("not an https:// URL or <owner>/<repo>")
		}
		return repoURL{URL: canon, Host: githubHost, GitHub: true, Username: DefaultTokenUsername(githubHost)}, nil
	}
	if !strings.EqualFold(raw[:i], "https") {
		return repoURL{}, repoURLError("only https:// URLs are supported")
	}
	rest := raw[i+3:]
	if strings.ContainsAny(rest, "?#") {
		return repoURL{}, repoURLError("a query (?) or fragment (#) is not allowed")
	}
	if strings.ContainsAny(rest, "%\\") {
		return repoURL{}, repoURLError("escapes (%) and backslashes are not allowed")
	}
	hostport, path := rest, ""
	if j := strings.IndexByte(rest, '/'); j >= 0 {
		hostport, path = rest[:j], rest[j:]
	}
	if strings.Contains(hostport, "@") || strings.Contains(path, "@") {
		return repoURL{}, repoURLError("a user name or password in the URL is not allowed (the app sends the host's stored token)")
	}
	host, err := NormalizeHost(hostport)
	if err != nil {
		return repoURL{}, repoURLError(err.Error())
	}
	if isGitHub(host) {
		// rc2 rules unchanged: no port (not even :443), exactly
		// /<owner>/<repo> with optional .git or trailing "/"
		if strings.Contains(hostport, ":") {
			return repoURL{}, repoURLError("GitHub repo URLs are https://github.com/<owner>/<repo>")
		}
		canon, err := link.NormalizeRepo("https://github.com" + path)
		if err != nil {
			return repoURL{}, repoURLError("GitHub repo URLs are https://github.com/<owner>/<repo>")
		}
		return repoURL{URL: canon, Host: githubHost, GitHub: true, Username: DefaultTokenUsername(githubHost)}, nil
	}
	p := strings.TrimSuffix(path, "/")
	segs := strings.Split(strings.TrimPrefix(p, "/"), "/")
	if !strings.HasPrefix(p, "/") || len(segs) < 2 || len(segs) > 20 {
		return repoURL{}, repoURLError("the path must be /<owner>/<repo> (GitLab subgroups are fine)")
	}
	for _, s := range segs {
		if !pathSegment.MatchString(s) {
			return repoURL{}, repoURLError(fmt.Sprintf("invalid path segment %q", s))
		}
	}
	if last := segs[len(segs)-1]; strings.EqualFold(last, ".git") {
		return repoURL{}, repoURLError("the path must be /<owner>/<repo> (GitLab subgroups are fine)")
	}
	return repoURL{URL: "https://" + host + p, Host: host, Username: DefaultTokenUsername(host)}, nil
}

// checkRepoURL returns the canonical URL AddRepo stores, or why raw is
// refused. The one exception is file:// for host-side tests and fixture
// tools that called mobiletest.AllowLocalRepos (unreachable from the apps).
func checkRepoURL(raw string) (string, error) {
	if mobiletest.LocalReposAllowed() && strings.HasPrefix(raw, "file://") {
		return raw, nil
	}
	r, err := parseRepoURL(raw)
	if err != nil {
		return "", err
	}
	return r.URL, nil
}

// RepoURLInfo checks a repo URL as AddRepo does (nothing is stored or
// fetched) and returns JSON {"url","host","github","username"}: the
// canonical URL, the host whose token AddRepo would use, whether it is
// GitHub (the app's GitHub token) and the default token user name for that
// host. The apps call it before AddRepo to show the host and ask for its
// token.
func RepoURLInfo(raw string) (string, error) {
	r, err := parseRepoURL(strings.TrimSpace(raw))
	if err != nil {
		return "", err
	}
	return jsonString(r)
}

type hostCred struct {
	username string
	token    string
}

// SetHostToken stores (in memory only: the apps keep it in the Keychain /
// StrongBox and set it again for every new Client) the token sent to the
// git host host (NormalizeHost form, never github.com: that is NewClient's
// token). username "" means DefaultTokenUsername(host). token "" removes the
// host's token. Only https requests to exactly that host (and port) carry it.
func (c *Client) SetHostToken(host, username, token string) error {
	h, err := NormalizeHost(host)
	if err != nil {
		return err
	}
	if isGitHub(h) {
		return errors.New("the github.com token is the GitHub token setting, not a host token")
	}
	username = strings.TrimSpace(username)
	token = strings.TrimSpace(token)
	if strings.ContainsAny(username, ":") || hasControl(username) || len(username) > 256 {
		return errors.New("invalid user name (no ':' or control characters)")
	}
	if hasControl(token) || strings.ContainsAny(token, " ") || len(token) > 4096 {
		return errors.New("invalid token (no spaces or control characters)")
	}
	c.credMu.Lock()
	defer c.credMu.Unlock()
	if token == "" {
		delete(c.hostCreds, h)
		return nil
	}
	if username == "" {
		username = DefaultTokenUsername(h)
	}
	c.hostCreds[h] = hostCred{username: username, token: token}
	return nil
}

func hasControl(s string) bool {
	for _, r := range s {
		if r < ' ' || r == 0x7f {
			return true
		}
	}
	return false
}

// urlHost is the NormalizeHost form of an https URL's host ("" for anything
// else: other schemes, userinfo, unparsable).
func urlHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil {
		return ""
	}
	h, err := NormalizeHost(u.Host)
	if err != nil {
		return ""
	}
	return h
}

// auth returns the credentials for repo URL raw: the GitHub token for
// https://github.com, a host token for exactly its host, else nothing. Never
// for http:// or another scheme.
func (c *Client) auth(raw string) transport.AuthMethod {
	h := urlHost(raw)
	if h == "" {
		return nil
	}
	if h == githubHost {
		if c.token == "" {
			return nil
		}
		return &hostAuth{host: h, username: DefaultTokenUsername(h), token: c.token}
	}
	c.credMu.Lock()
	cred, ok := c.hostCreds[h]
	c.credMu.Unlock()
	if !ok {
		return nil
	}
	return &hostAuth{host: h, username: cred.username, token: cred.token}
}

// tokenLabel names the token used for raw in error messages.
func (c *Client) tokenLabel(raw string) string {
	h := urlHost(raw)
	if h == "" || h == githubHost {
		return "GitHub token"
	}
	return "token for " + h
}

// hostAuth is HTTP Basic auth bound to one host: SetAuth adds the header only
// to https requests for that exact host, whatever URL go-git builds the
// request for (a second line behind go-git's redirect stripping).
type hostAuth struct {
	host     string
	username string
	token    string
}

func (a *hostAuth) SetAuth(r *http.Request) {
	if r == nil || r.URL == nil || !strings.EqualFold(r.URL.Scheme, "https") || r.URL.User != nil {
		return
	}
	if h, err := NormalizeHost(r.URL.Host); err != nil || h != a.host {
		return
	}
	r.SetBasicAuth(a.username, a.token)
}

func (a *hostAuth) Name() string { return "http-basic-auth" }

// String never shows the token.
func (a *hostAuth) String() string {
	return fmt.Sprintf("%s - %s:<token> for %s", a.Name(), a.username, a.host)
}
