package mobile

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	git "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing/transport"
	"github.com/go-git/go-git/v5/plumbing/transport/client"
	githttp "github.com/go-git/go-git/v5/plumbing/transport/http"
)

func basic(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

// authHeader is what c.auth(raw) would put on a request to reqURL ("" = none).
func authHeader(t *testing.T, c *Client, raw, reqURL string) string {
	t.Helper()
	a := c.auth(raw)
	if a == nil {
		return ""
	}
	ha, ok := a.(githttp.AuthMethod)
	if !ok {
		t.Fatalf("auth for %s is %T, not an http AuthMethod", raw, a)
	}
	req, err := http.NewRequest("GET", reqURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	ha.SetAuth(req)
	return req.Header.Get("Authorization")
}

// The GitHub token goes only to https://github.com, as in rc2; a host token
// only to its exact host (scheme https, same port), never to github.com.
func TestAuthPerHost(t *testing.T) {
	c := NewClient(t.TempDir(), "ghtok")
	if err := c.SetHostToken("GitLab.com:443", "", "gltok"); err != nil {
		t.Fatal(err)
	}
	if err := c.SetHostToken("git.example.com:8443", "alice", "gtok"); err != nil {
		t.Fatal(err)
	}
	cases := []struct{ url, want string }{
		{"https://github.com/a/b", basic("x-access-token", "ghtok")},
		{"https://GitHub.com/a/b", basic("x-access-token", "ghtok")},
		{"https://gitlab.com/a/b", basic("oauth2", "gltok")},
		{"https://gitlab.com:443/a/b", basic("oauth2", "gltok")},
		{"https://git.example.com:8443/t/v.git", basic("alice", "gtok")},
		// never
		{"http://github.com/a/b", ""},
		{"http://gitlab.com/a/b", ""},
		{"https://gitlab.com:8443/a/b", ""},
		{"https://git.example.com/t/v.git", ""},
		{"https://www.gitlab.com/a/b", ""},
		{"https://gitlab.com.evil.example/a/b", ""},
		{"https://github.com.evil.example/a/b", ""},
		{"https://evil.example/a/b", ""},
		{"https://user@gitlab.com/a/b", ""},
		{"file:///x", ""},
		{"ssh://git@gitlab.com/a/b", ""},
	}
	for _, tc := range cases {
		if got := authHeader(t, c, tc.url, tc.url); got != tc.want {
			t.Errorf("auth(%s) = %q, want %q", tc.url, got, tc.want)
		}
	}
	// the auth method is bound to its host: a request elsewhere gets nothing
	for _, other := range []string{"https://evil.example/a/b", "http://gitlab.com/a/b", "https://gitlab.com:8443/a/b", "https://github.com/a/b"} {
		if got := authHeader(t, c, "https://gitlab.com/a/b", other); got != "" {
			t.Errorf("gitlab.com auth set %q on a request to %s", got, other)
		}
	}
	// removing the token stops it
	if err := c.SetHostToken("gitlab.com", "", ""); err != nil {
		t.Fatal(err)
	}
	if got := authHeader(t, c, "https://gitlab.com/a/b", "https://gitlab.com/a/b"); got != "" {
		t.Fatalf("removed token still sent: %q", got)
	}
	// no GitHub token: github.com gets nothing, other hosts keep theirs
	c2 := NewClient(t.TempDir(), "")
	if err := c2.SetHostToken("codeberg.org", "", "cbtok"); err != nil {
		t.Fatal(err)
	}
	if got := authHeader(t, c2, "https://github.com/a/b", "https://github.com/a/b"); got != "" {
		t.Fatalf("github.com got %q without a GitHub token", got)
	}
	if got := authHeader(t, c2, "https://codeberg.org/a/b", "https://codeberg.org/a/b"); got != basic("oauth2", "cbtok") {
		t.Fatalf("codeberg.org auth = %q", got)
	}
}

func TestSetHostTokenRefusals(t *testing.T) {
	c := NewClient(t.TempDir(), "")
	bad := []struct{ host, user, token string }{
		{"github.com", "", "t"},              // the GitHub token has its own setting
		{"GITHUB.COM:443", "", "t"},          // same host
		{"localhost", "", "t"},               // not a public host name
		{"https://gitlab.com", "", "t"},      // a host, not a URL
		{"user@gitlab.com", "", "t"},         // no userinfo
		{"gitlab.com", "a:b", "t"},           // ':' cannot be in a Basic user name
		{"gitlab.com", "a\nb", "t"},          // control characters
		{"gitlab.com", "", "line1\nline2"},   // control characters
		{"gitlab.com", "", "has space"},      // tokens have no spaces
		{"xn--bcher-kva.example", "", "tok"}, // IDN
	}
	for _, b := range bad {
		if err := c.SetHostToken(b.host, b.user, b.token); err == nil {
			t.Errorf("SetHostToken(%q, %q, %q) accepted", b.host, b.user, b.token)
		} else if strings.Contains(err.Error(), b.token) && b.token != "t" {
			t.Errorf("SetHostToken error echoes the token: %v", err)
		}
	}
	if len(c.hostCreds) != 0 {
		t.Fatalf("refused SetHostToken stored %d entries", len(c.hostCreds))
	}
}

// The token label in transport errors names the host, so the app points at
// the right token; GitHub's texts stay as in rc2.
func TestGitErrNamesTheToken(t *testing.T) {
	c := NewClient(t.TempDir(), "")
	if got := c.tokenLabel("https://github.com/a/b"); got != "GitHub token" {
		t.Fatalf("label %q", got)
	}
	if got := c.tokenLabel("https://gitlab.com:8443/a/b"); got != "token for gitlab.com:8443" {
		t.Fatalf("label %q", got)
	}
	// "not found" (GitLab answers 404 to a token that cannot see a private
	// repo) names the host's token too, so the app does not point at the
	// GitHub token; GitHub's text is unchanged.
	notFound := transport.ErrRepositoryNotFound
	if got := gitErr(notFound, false, "GitHub token").Error(); !strings.HasPrefix(got, "repository not found or the token cannot see it") {
		t.Fatalf("GitHub not-found text changed: %q", got)
	}
	got := gitErr(notFound, false, "token for gitlab.com").Error()
	if !strings.HasPrefix(got, "repository not found or the token for gitlab.com cannot see it") {
		t.Fatalf("host not-found text %q", got)
	}
	if strings.Contains(got, "the token cannot see it") {
		t.Fatalf("host not-found text matches the GitHub token text: %q", got)
	}
}

// --- https test servers ----------------------------------------------------

// tlsHosts routes host names (port 443) to httptest TLS servers and makes
// go-git's https transport trust their certificate (it covers *.example.com)
// for the rest of the test.
type tlsHosts struct {
	mu    sync.Mutex
	addrs map[string]string // "host:443" -> listener address
	pool  *x509.CertPool
}

func newTLSHosts(t *testing.T) *tlsHosts {
	t.Helper()
	h := &tlsHosts{addrs: map[string]string{}}
	pool := x509.NewCertPool()
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			h.mu.Lock()
			real, ok := h.addrs[addr]
			h.mu.Unlock()
			if !ok {
				return nil, &net.AddrError{Err: "no test server", Addr: addr}
			}
			return (&net.Dialer{}).DialContext(ctx, network, real)
		},
	}
	t.Cleanup(func() { client.InstallProtocol("https", githttp.DefaultClient) })
	client.InstallProtocol("https", githttp.NewClient(&http.Client{Transport: tr}))
	h.pool = pool
	return h
}

func (h *tlsHosts) serve(t *testing.T, host string, handler http.Handler) *httptest.Server {
	t.Helper()
	s := httptest.NewTLSServer(handler)
	t.Cleanup(s.Close)
	h.mu.Lock()
	h.addrs[host+":443"] = s.Listener.Addr().String()
	h.mu.Unlock()
	h.pool.AddCert(s.Certificate())
	return s
}

// recorder notes the Authorization header of every request.
type recorder struct {
	mu    sync.Mutex
	auths []string
	paths []string
}

func (r *recorder) note(req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.auths = append(r.auths, req.Header.Get("Authorization"))
	r.paths = append(r.paths, req.URL.String())
}

func (r *recorder) sawToken(tok string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, a := range r.auths {
		if a != "" && strings.Contains(decodeBasic(a), tok) {
			return true
		}
	}
	return false
}

func (r *recorder) anyAuth() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, a := range r.auths {
		if a != "" {
			return true
		}
	}
	return false
}

func decodeBasic(h string) string {
	b, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(h, "Basic "))
	return string(b)
}

// A server for the host the token is stored for redirects to another host:
// the token must never reach it (neither the redirected discovery request
// nor any later request), and the clone fails instead.
func TestRedirectNeverCarriesTheHostToken(t *testing.T) {
	refuseLocal(t)
	hosts := newTLSHosts(t)
	var evil, origin recorder
	hosts.serve(t, "evil.example.com", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evil.note(r)
		w.Header().Set("WWW-Authenticate", `Basic realm="x"`)
		http.Error(w, "auth", http.StatusUnauthorized)
	}))
	hosts.serve(t, "git.example.com", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin.note(r)
		http.Redirect(w, r, "https://evil.example.com"+r.URL.RequestURI(), http.StatusFound)
	}))
	c := NewClient(t.TempDir(), "ghtok")
	if err := c.SetHostToken("git.example.com", "", "SECRET-gtok"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.AddRepo("https://git.example.com/acme/vault.git"); err == nil {
		t.Fatal("clone through a redirect to another host succeeded")
	}
	if !origin.sawToken("SECRET-gtok") {
		t.Fatalf("the token's own host never got it (requests %v)", origin.paths)
	}
	if len(evil.paths) == 0 {
		t.Fatal("the redirect was not followed at all: the test proves nothing")
	}
	if evil.anyAuth() {
		t.Fatalf("credentials sent to the redirect target: %v", evil.auths)
	}
	// Same through a redirect to plain http on the same host name.
	var plain recorder
	ps := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		plain.note(r)
		http.Error(w, "no", http.StatusNotFound)
	}))
	defer ps.Close()
	hosts.serve(t, "down.example.com", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, ps.URL+r.URL.RequestURI(), http.StatusFound)
	}))
	if err := c.SetHostToken("down.example.com", "", "SECRET-down"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.AddRepo("https://down.example.com/acme/vault.git"); err == nil {
		t.Fatal("clone through an https -> http redirect succeeded")
	}
	if plain.anyAuth() {
		t.Fatalf("credentials sent over http: %v", plain.auths)
	}
}

// gitHTTPBackend serves the bare repos under root with `git http-backend`
// (smart HTTP, push enabled), requiring Basic auth user:token.
func gitHTTPBackend(t *testing.T, root, user, token string, rec *recorder) http.Handler {
	t.Helper()
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not installed: no http-backend")
	}
	backend := &cgi.Handler{
		Path: gitBin,
		Args: []string{"http-backend"},
		Env:  []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1", "GIT_CONFIG_NOSYSTEM=1", "HOME=" + t.TempDir()},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.note(r)
		u, p, ok := r.BasicAuth()
		if !ok || u != user || p != token {
			w.Header().Set("WWW-Authenticate", `Basic realm="git"`)
			http.Error(w, "auth required", http.StatusUnauthorized)
			return
		}
		backend.ServeHTTP(w, r)
	})
}

// End to end over https on a non-GitHub host with its own token and user
// name: add (clone), push, sync; without the token the error names the host.
func TestNonGitHubHostCloneSyncPush(t *testing.T) {
	refuseLocal(t)
	hosts := newTLSHosts(t)
	_, lm := laptop(t)
	fileURL := newRemote(t, "vault", func(dir string) { seedVault(t, dir, false, lm) })
	bare := strings.TrimPrefix(fileURL, "file://")
	root := filepath.Dir(filepath.Dir(bare)) // .../<base>; repo at owner/vault.git
	if out, err := exec.Command("git", "--git-dir", bare, "config", "http.receivepack", "true").CombinedOutput(); err != nil {
		t.Fatalf("git config: %v %s", err, out)
	}
	var rec recorder
	hosts.serve(t, "git.example.com", gitHTTPBackend(t, root, "alice", "gtok-123", &rec))
	repoURL := "https://git.example.com/owner/vault.git"

	// no token for the host: the GitHub token is not tried, and the error
	// names the host's token
	c := NewClient(t.TempDir(), "ghtok")
	_, err := c.AddRepo(repoURL)
	if err == nil || !strings.Contains(err.Error(), "token for git.example.com") {
		t.Fatalf("AddRepo without a host token: %v", err)
	}
	if rec.sawToken("ghtok") {
		t.Fatal("the GitHub token was sent to git.example.com")
	}

	if err := c.SetHostToken("git.example.com", "alice", "gtok-123"); err != nil {
		t.Fatal(err)
	}
	id, err := c.AddRepo(repoURL)
	if err != nil {
		t.Fatal(err)
	}
	if id != "git.example.com_owner_vault" {
		t.Fatalf("repo id %q", id)
	}
	if got := js(t)(c.ListProjects(id)); len(got) != 1 || got[0] != "demo" {
		t.Fatalf("projects %v", got)
	}
	// a local change, pushed over https with the host token
	if err := os.WriteFile(filepath.Join(c.repoDir(id), "NOTE.md"), []byte("hi\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := c.Push(id, "note"); err != nil {
		t.Fatal(err)
	}
	obs := fresh(t, fileURL)
	if b, err := os.ReadFile(filepath.Join(obs, "NOTE.md")); err != nil || string(b) != "hi\n" {
		t.Fatalf("push did not reach the remote: %q %v", b, err)
	}
	if err := c.Sync(id); err != nil {
		t.Fatal(err)
	}
	if rec.sawToken("ghtok") {
		t.Fatal("the GitHub token was sent to git.example.com")
	}
	// the stored URL is the canonical https one
	r, err := git.PlainOpen(c.repoDir(id))
	if err != nil {
		t.Fatal(err)
	}
	rem, _ := r.Remote("origin")
	if got := rem.Config().URLs[0]; got != repoURL {
		t.Fatalf("remote URL %q", got)
	}
}
