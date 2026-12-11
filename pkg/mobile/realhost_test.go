package mobile

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	git "github.com/go-git/go-git/v5"
	gitconfig "github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/plumbing/transport/client"
	githttp "github.com/go-git/go-git/v5/plumbing/transport/http"
)

// The phone's https-only git path against real git hosts (rc1 "Forgejo CI
// test (other git hosts)" and "real gitlab.com check in CI"). One flow
// (hostFlow) for both; each host's test is gated by environment variables
// and skips without them.
//
// Forgejo (Codeberg runs Forgejo, Gitea is its parent): scripts/forgejo-test.sh
// starts a container and sets
//
//	PQVOLT_FORGEJO_TEST_URL       https://<host>/<owner>/<repo>.git, a private repo without any commit
//	PQVOLT_FORGEJO_TEST_EMPTY_URL another private repo without any commit (stays empty)
//	PQVOLT_FORGEJO_TEST_OTHER_URL a private repo the tokens are not limited to
//	PQVOLT_FORGEJO_TEST_ADDR      host:port the test dials for <host>:443
//	PQVOLT_FORGEJO_TEST_TOKEN     token with write:repository, limited to URL and EMPTY_URL
//	PQVOLT_FORGEJO_TEST_RO_TOKEN  token with read:repository, limited to URL
//	PQVOLT_TEST_CA_FILE           PEM CA of the server certificate
//
// Trust seam: forgejoTransport installs go-git's https client with exactly
// that CA as its only root and a dialer that reaches only <host>:443. It
// lives in this _test.go file, so it is never compiled into the apps' or the
// CLI's binaries: production https keeps go-git's default client (system
// roots, real DNS). The gitlab.com test uses that default client unchanged.
//
// gitlab.com (ci.yml job gitlab, from the repo secrets GITLAB_TEST_*):
//
//	PQVOLT_GITLAB_TEST_USER      account user name
//	PQVOLT_GITLAB_TEST_PASSWORD  its password, given as the host token (no 2FA on that account)
//	PQVOLT_GITLAB_TEST_REPO      <owner>/<project> or https://gitlab.com/<owner>/<project>
//	PQVOLT_GITLAB_TEST_RUN       optional run name (CI: run id + attempt): own project and machine per run

type forgejoEnv struct {
	url, emptyURL, otherURL, host, addr, token, roToken, caFile string
}

func forgejoSetup(t *testing.T) *forgejoEnv {
	t.Helper()
	e := &forgejoEnv{
		url:      os.Getenv("PQVOLT_FORGEJO_TEST_URL"),
		emptyURL: os.Getenv("PQVOLT_FORGEJO_TEST_EMPTY_URL"),
		otherURL: os.Getenv("PQVOLT_FORGEJO_TEST_OTHER_URL"),
		addr:     os.Getenv("PQVOLT_FORGEJO_TEST_ADDR"),
		token:    os.Getenv("PQVOLT_FORGEJO_TEST_TOKEN"),
		roToken:  os.Getenv("PQVOLT_FORGEJO_TEST_RO_TOKEN"),
		caFile:   os.Getenv("PQVOLT_TEST_CA_FILE"),
	}
	if e.url == "" {
		t.Skip("PQVOLT_FORGEJO_TEST_URL not set (scripts/forgejo-test.sh runs this against a Forgejo container)")
	}
	if e.emptyURL == "" || e.otherURL == "" || e.addr == "" || e.token == "" || e.roToken == "" || e.caFile == "" {
		t.Fatal("PQVOLT_FORGEJO_TEST_URL needs PQVOLT_FORGEJO_TEST_EMPTY_URL, _OTHER_URL, _ADDR, _TOKEN, _RO_TOKEN and PQVOLT_TEST_CA_FILE")
	}
	refuseLocal(t) // the apps' rules: no file:// escape hatch
	info := decodeInfo(t, e.url)
	if info.GitHub || info.URL != e.url || info.Username != "oauth2" {
		t.Fatalf("RepoURLInfo(%s) = %+v", e.url, info)
	}
	e.host = info.Host
	forgejoTransport(t, e)
	return e
}

type urlInfo struct {
	URL, Host, Username string
	GitHub              bool
}

func decodeInfo(t *testing.T, raw string) urlInfo {
	t.Helper()
	s, err := RepoURLInfo(raw)
	if err != nil {
		t.Fatalf("RepoURLInfo: %v", err)
	}
	var i urlInfo
	if err := json.Unmarshal([]byte(s), &i); err != nil {
		t.Fatal(err)
	}
	return i
}

// forgejoTransport: see the file comment.
func forgejoTransport(t *testing.T, e *forgejoEnv) {
	t.Helper()
	pem, err := os.ReadFile(e.caFile)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		t.Fatalf("no certificate in %s", e.caFile)
	}
	want := e.host + ":443"
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 10 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != want {
				return nil, &net.AddrError{Err: "not the test Forgejo", Addr: addr}
			}
			return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, e.addr)
		},
		ResponseHeaderTimeout: 60 * time.Second,
	}
	t.Cleanup(func() { client.InstallProtocol("https", githttp.DefaultClient) })
	client.InstallProtocol("https", githttp.NewClient(&http.Client{Transport: tr, Timeout: 2 * time.Minute}))
}

// within fails the test if f does not return in d (a refusal must never hang).
func within[T any](t *testing.T, d time.Duration, what string, f func() (T, error)) (T, error) {
	t.Helper()
	type res struct {
		v   T
		err error
	}
	ch := make(chan res, 1)
	go func() {
		v, err := f()
		ch <- res{v, err}
	}()
	select {
	case r := <-ch:
		return r.v, r.err
	case <-time.After(d):
		t.Fatalf("%s: no answer after %s", what, d)
	}
	var zero T
	return zero, nil
}

func do(t *testing.T, d time.Duration, what string, f func() error) error {
	t.Helper()
	_, err := within(t, d, what, func() (struct{}, error) { return struct{}{}, f() })
	return err
}

// redact replaces every secret in s (an error text about to be logged).
func redact(s string, secrets []string) string {
	for _, x := range secrets {
		if x != "" {
			s = strings.ReplaceAll(s, x, "<redacted>")
		}
	}
	return s
}

// wantErr checks err carries parts and no secret, then logs it.
func wantErr(t *testing.T, what string, err error, secrets []string, parts ...string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: no error, want %q", what, parts)
	}
	msg := err.Error()
	for _, s := range secrets {
		if s != "" && strings.Contains(msg, s) {
			t.Fatalf("%s: the error text carries a secret: %q", what, redact(msg, secrets))
		}
	}
	for _, p := range parts {
		if !strings.Contains(msg, p) {
			t.Fatalf("%s: error %q, want it to contain %q", what, redact(msg, secrets), p)
		}
	}
	t.Logf("%s: %v", what, msg)
}

// A refused add stores nothing: no repo listed afterwards.
func noRepos(t *testing.T, c *Client) {
	t.Helper()
	s, err := c.ListRepos()
	if err != nil {
		t.Fatal(err)
	}
	if s != "[]" && s != "null" {
		t.Fatalf("a refused add left repos behind: %s", s)
	}
}

// --- the shared flow -------------------------------------------------------

type hostCase struct {
	url, host, user, token string
	project, machineID     string
	secrets                []string // never logged
	limit                  time.Duration
}

type hostRun struct {
	a, b       *Client
	aID, bID   string
	pi         *identity
	project    string
	seededRepo bool
}

// retryPush runs a push-like f again after a Sync when another writer pushed
// in between (parallel CI runs share the gitlab.com repo).
func retryPush(t *testing.T, hc hostCase, c *Client, id, what string, f func() error) error {
	t.Helper()
	var err error
	for i := 0; i < 3; i++ {
		if err = do(t, hc.limit, what, f); err == nil || !errors.Is(err, errSyncConflict) {
			return err
		}
		t.Logf("%s: the remote moved, retrying", what)
		if err := do(t, hc.limit, what+" sync", func() error { return c.Sync(id) }); err != nil {
			return err
		}
	}
	return err
}

// seedRepo gives a repo without any commit its first commit (a README, as
// "Add a README" does when the repo is created in the web UI): the apps
// cannot start a vault in a repo without commits (AddRepo: "remote
// repository is empty"). Test setup only, through the installed https
// transport, credentials in BasicAuth (never in the URL).
func seedRepo(t *testing.T, hc hostCase) {
	t.Helper()
	dir := t.TempDir()
	main := plumbing.NewBranchReferenceName("main")
	r, err := git.PlainInitWithOptions(dir, &git.PlainInitOptions{InitOptions: git.InitOptions{DefaultBranch: main}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("pqvolt test vault\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	wt, _ := r.Worktree()
	if _, err := wt.Add("README.md"); err != nil {
		t.Fatal(err)
	}
	if _, err := wt.Commit("Initial commit", &git.CommitOptions{Author: &object.Signature{Name: "pqvolt test", Email: "test@example.com", When: time.Now()}}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.CreateRemote(&gitconfig.RemoteConfig{Name: "origin", URLs: []string{hc.url}}); err != nil {
		t.Fatal(err)
	}
	user := hc.user
	if user == "" {
		user = DefaultTokenUsername(hc.host)
	}
	err = do(t, hc.limit, "seed push", func() error {
		return r.Push(&git.PushOptions{RemoteName: "origin", Auth: &githttp.BasicAuth{Username: user, Password: hc.token},
			RefSpecs: []gitconfig.RefSpec{"refs/heads/main:refs/heads/main"}})
	})
	if err != nil {
		t.Fatalf("seed push: %s", redact(err.Error(), hc.secrets))
	}
}

// hostFlow is the phone's path on hc: add by URL with the host token (an
// empty repo is refused cleanly and seeded first), join, create
// hc.project/default, put a secret, push; a second client (a fresh install
// of the same device) adds, unlocks and reads it, then syncs a later change.
// The project and the machine file are removed again (pushed) when the test
// ends, so a shared repo does not grow per run.
func hostFlow(t *testing.T, hc hostCase) *hostRun {
	t.Helper()
	fail := func(format string, args ...any) {
		t.Helper()
		t.Fatal(redact(fmt.Sprintf(format, args...), hc.secrets))
	}
	run := &hostRun{project: hc.project}
	a := NewClient(t.TempDir(), "github-token-never-sent")
	if err := a.SetHostToken(hc.host, hc.user, hc.token); err != nil {
		fail("SetHostToken: %v", err)
	}
	id, err := within(t, hc.limit, "add", func() (string, error) { return a.AddRepo(hc.url) })
	if err != nil && strings.Contains(err.Error(), "remote repository is empty") {
		wantErr(t, "AddRepo of the repo without commits", err, hc.secrets, "remote repository is empty")
		noRepos(t, a)
		seedRepo(t, hc)
		run.seededRepo = true
		id, err = within(t, hc.limit, "add after seeding", func() (string, error) { return a.AddRepo(hc.url) })
	}
	if err != nil {
		fail("AddRepo: %v", err)
	}
	if want := idUnsafe.ReplaceAllString(hc.host, "-") + "_" + repoPathID(t, hc.url); id != want {
		fail("repo id %q, want %q", id, want)
	}
	run.a, run.aID = a, id

	pi := &identity{id: hc.machineID, ck: newP256(t), s: softSealer(t)}
	err = retryPush(t, hc, a, id, "join", func() error {
		var e error
		pi.blob, e = a.Join(id, pi.id, "CI", pi.ck, pi.s)
		return e
	})
	if err != nil {
		fail("Join: %v", err)
	}
	run.pi = pi
	t.Cleanup(func() { hostCleanup(t, hc, run) })

	if err := do(t, hc.limit, "create environment", func() error {
		return a.CreateEnvironment(id, hc.project, "default", pi.id, pi.ck, pi.s, pi.blob)
	}); err != nil {
		fail("CreateEnvironment: %v", err)
	}
	if err := a.Put(id, hc.project, "default", "DB_PASSWORD", "s3cret-"+hc.project); err != nil {
		fail("Put: %v", err)
	}
	if err := retryPush(t, hc, a, id, "push", func() error { return a.Push(id, hc.project+"/default: DB_PASSWORD") }); err != nil {
		fail("Push: %v", err)
	}

	b := NewClient(t.TempDir(), "")
	if err := b.SetHostToken(hc.host, hc.user, hc.token); err != nil {
		fail("SetHostToken: %v", err)
	}
	bid, err := within(t, hc.limit, "second add", func() (string, error) { return b.AddRepo(hc.url) })
	if err != nil {
		fail("second AddRepo: %v", err)
	}
	run.b, run.bID = b, bid
	if err := b.Unlock(bid, hc.project, "default", pi.id, pi.ck, pi.s, pi.blob); err != nil {
		fail("second Unlock: %v", err)
	}
	if v, err := b.Reveal(bid, hc.project, "default", "DB_PASSWORD"); err != nil || v != "s3cret-"+hc.project {
		fail("second Reveal: %q %v", v, err)
	}

	if err := a.Put(id, hc.project, "default", "API_KEY", "k2"); err != nil {
		fail("Put: %v", err)
	}
	if err := retryPush(t, hc, a, id, "second push", func() error { return a.Push(id, hc.project+"/default: API_KEY") }); err != nil {
		fail("second Push: %v", err)
	}
	if err := do(t, hc.limit, "sync", func() error { return b.Sync(bid) }); err != nil {
		fail("Sync: %v", err)
	}
	if v, err := b.Reveal(bid, hc.project, "default", "API_KEY"); err != nil || v != "k2" {
		fail("Reveal after Sync: %q %v", v, err)
	}
	return run
}

// hostCleanup removes the run's project and machine file and pushes that
// (best effort: a failure is reported, the test's own result stays).
func hostCleanup(t *testing.T, hc hostCase, run *hostRun) {
	a, id := run.a, run.aID
	if err := do(t, hc.limit, "cleanup sync", func() error { return a.Sync(id) }); err != nil {
		t.Errorf("cleanup: sync: %s", redact(err.Error(), hc.secrets))
		return
	}
	dir := a.repoDir(id)
	os.RemoveAll(filepath.Join(dir, run.project))
	os.Remove(filepath.Join(dir, "machines", run.pi.id+".json"))
	if err := retryPush(t, hc, a, id, "cleanup push", func() error { return a.Push(id, "test cleanup: "+run.project) }); err != nil {
		t.Errorf("cleanup: push: %s", redact(err.Error(), hc.secrets))
		return
	}
	// the remote really lost them
	c := NewClient(t.TempDir(), "")
	if err := c.SetHostToken(hc.host, hc.user, hc.token); err != nil {
		t.Error(err)
		return
	}
	cid, err := within(t, hc.limit, "cleanup check", func() (string, error) { return c.AddRepo(hc.url) })
	if err != nil {
		t.Errorf("cleanup check: %s", redact(err.Error(), hc.secrets))
		return
	}
	for _, p := range []string{run.project, filepath.Join("machines", run.pi.id+".json")} {
		if _, err := os.Stat(filepath.Join(c.repoDir(cid), p)); err == nil {
			t.Errorf("cleanup: %s is still in the repo", p)
		}
	}
	t.Logf("cleanup: removed %s and machine %s", run.project, run.pi.id)
}

// repoPathID is repoIDFromURL of raw (owner_repo).
func repoPathID(t *testing.T, raw string) string {
	t.Helper()
	id, err := repoIDFromURL(raw)
	if err != nil {
		t.Fatalf("repoIDFromURL(%s): %v", raw, err)
	}
	return id
}

func randHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// --- Forgejo -----------------------------------------------------------------

// Refusals, each with its message, within seconds and storing nothing:
// http://, no token, a wrong token, a repo the token is not limited to, a
// repo without any commit. The read-only token's push is in
// TestForgejoAddCreatePushSync.
func TestForgejoRefusals(t *testing.T) {
	e := forgejoSetup(t)
	const limit = 60 * time.Second
	wrong := randHex(t, 20)
	secrets := []string{e.token, e.roToken, wrong}

	c := NewClient(t.TempDir(), "")
	httpURL := "http://" + strings.TrimPrefix(e.url, "https://")
	_, err := within(t, limit, "http:// add", func() (string, error) { return c.AddRepo(httpURL) })
	wantErr(t, "AddRepo("+httpURL+")", err, secrets, "only https:// URLs are supported")
	if _, err := RepoURLInfo(httpURL); err == nil {
		t.Fatalf("RepoURLInfo accepted %s", httpURL)
	}
	noRepos(t, c)

	_, err = within(t, limit, "add without a token", func() (string, error) { return c.AddRepo(e.otherURL) })
	wantErr(t, "AddRepo without a token", err, secrets, "token for "+e.host+" missing or invalid")
	noRepos(t, c)

	if err := c.SetHostToken(e.host, "", wrong); err != nil {
		t.Fatal(err)
	}
	_, err = within(t, limit, "add with a wrong token", func() (string, error) { return c.AddRepo(e.otherURL) })
	wantErr(t, "AddRepo with a wrong token", err, secrets, "token for "+e.host+" missing or invalid")
	noRepos(t, c)

	if err := c.SetHostToken(e.host, "", e.token); err != nil {
		t.Fatal(err)
	}
	_, err = within(t, limit, "add a repo outside the token's repos", func() (string, error) { return c.AddRepo(e.otherURL) })
	wantErr(t, "AddRepo of a repo the token is not limited to", err, secrets, "the token for "+e.host+" has no access to this repo")
	noRepos(t, c)

	_, err = within(t, limit, "add an empty repo", func() (string, error) { return c.AddRepo(e.emptyURL) })
	wantErr(t, "AddRepo of a repo without commits", err, secrets, "remote repository is empty")
	noRepos(t, c)
}

// The phone's whole path (hostFlow) on an empty repo with the token's default
// user name oauth2; then a read-only token reads but cannot push.
func TestForgejoAddCreatePushSync(t *testing.T) {
	e := forgejoSetup(t)
	hc := hostCase{url: e.url, host: e.host, token: e.token, project: "demo", machineID: "forgejo-phone-0a1b2c3d",
		secrets: []string{e.token, e.roToken}, limit: 2 * time.Minute}
	run := hostFlow(t, hc)
	if !run.seededRepo {
		t.Fatal("the test repo had commits already: the empty-repo refusal was not exercised")
	}
	pi := run.pi

	r := NewClient(t.TempDir(), "")
	if err := r.SetHostToken(e.host, "", e.roToken); err != nil {
		t.Fatal(err)
	}
	rid, err := within(t, hc.limit, "read-only add", func() (string, error) { return r.AddRepo(e.url) })
	if err != nil {
		t.Fatalf("AddRepo with the read-only token: %v", err)
	}
	if err := r.Unlock(rid, hc.project, "default", pi.id, pi.ck, pi.s, pi.blob); err != nil {
		t.Fatal(err)
	}
	if err := r.Put(rid, hc.project, "default", "RO", "x"); err != nil {
		t.Fatal(err)
	}
	err = do(t, hc.limit, "read-only push", func() error { return r.Push(rid, "must fail") })
	wantErr(t, "Push with the read-only token", err, hc.secrets, "the token for "+e.host+" needs write access to this repo")
	// the refused change stays local, the remote is unchanged
	if err := do(t, hc.limit, "sync after refusal", func() error { return run.b.Sync(run.bID) }); err != nil {
		t.Fatal(err)
	}
	if _, err := run.b.Reveal(run.bID, hc.project, "default", "RO"); err == nil {
		t.Fatal("the read-only push reached the remote")
	}
}

// --- gitlab.com ----------------------------------------------------------------

// The same flow against the real gitlab.com with the test account's user name
// and token in the token field (no wrong-password refusal: it would count toward gitlab.com's login limits). Skips
// (never fails) without the secrets.
func TestGitLabAddCreatePushSync(t *testing.T) {
	user := os.Getenv("PQVOLT_GITLAB_TEST_USER")
	pass := os.Getenv("PQVOLT_GITLAB_TEST_PASSWORD")
	repo := strings.TrimSpace(os.Getenv("PQVOLT_GITLAB_TEST_REPO"))
	if user == "" || pass == "" || repo == "" {
		t.Skip("GitLab secrets not set (PQVOLT_GITLAB_TEST_USER, _PASSWORD, _REPO): gitlab.com check skipped")
	}
	refuseLocal(t)
	secrets := []string{pass}
	url := repo
	if !strings.Contains(repo, "://") {
		url = "https://gitlab.com/" + strings.Trim(repo, "/")
	}
	info := decodeInfo(t, url)
	if info.Host != "gitlab.com" || info.GitHub || info.Username != "oauth2" {
		// never send the password anywhere but gitlab.com
		t.Fatalf("PQVOLT_GITLAB_TEST_REPO is not a gitlab.com repo (host %q)", info.Host)
	}
	runName := os.Getenv("PQVOLT_GITLAB_TEST_RUN")
	if runName == "" {
		runName = fmt.Sprintf("local-%d-%s", time.Now().Unix(), randHex(t, 3))
	}
	project, err := NormalizeProjectName("ci-" + runName)
	if err != nil {
		t.Fatal(err)
	}
	hc := hostCase{url: info.URL, host: info.Host, user: user, token: pass, project: project, machineID: project,
		secrets: secrets, limit: 2 * time.Minute}

	// A refused or expired token must say so (the test token expires 2027-12-11), not fail confusingly.
	gitlabTokenCheck(t, info.URL, user, pass)

	// No wrong-password refusal here: a failed login per run counts toward gitlab.com's
	// failed-login limits (Forgejo covers the refusals).
	hostFlow(t, hc)
}

// gitlabTokenCheck asks gitlab.com's smart-HTTP endpoint once with the test credentials and fails
// with a clear message when the token is refused or expired. The token is never printed.
func gitlabTokenCheck(t *testing.T, repoURL, user, token string) {
	t.Helper()
	req, err := http.NewRequest("GET", strings.TrimSuffix(repoURL, "/")+"/info/refs?service=git-receive-pack", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth(user, token)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := http.DefaultClient.Do(req.WithContext(ctx))
	if err != nil {
		t.Skipf("gitlab.com not reachable (%s): check skipped", redact(err.Error(), []string{token}))
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		t.Fatalf("GitLab test token refused or expired (it expires 2027-12-11): renew GITLAB_TEST_PASSWORD (HTTP %d)", resp.StatusCode)
	}
}
