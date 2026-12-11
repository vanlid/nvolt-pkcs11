package selfupdate

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGitHubReleases(t *testing.T) {
	var gotPath, gotAccept, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotAccept, gotAuth = r.URL.RequestURI(), r.Header.Get("Accept"), r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[
		  {"tag_name": "v1.0.25.3-rc1", "name": "v1.0.25.3-rc1", "draft": false, "prerelease": true,
		   "html_url": "https://github.com/pqvolt/pqvolt/releases/tag/v1.0.25.3-rc1",
		   "assets": [{"name": "release.json", "browser_download_url": "https://github.com/pqvolt/pqvolt/releases/download/v1.0.25.3-rc1/release.json", "size": 10}]},
		  {"tag_name": "dev", "name": "v1.0.25.3-dev.4.gabcdef0", "draft": false, "prerelease": true, "assets": []}
		]`))
	}))
	defer srv.Close()

	gh := &GitHub{API: srv.URL, Repo: "pqvolt/pqvolt", Client: srv.Client()}
	rels, err := gh.Releases(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/repos/pqvolt/pqvolt/releases?per_page=100" {
		t.Errorf("path = %s", gotPath)
	}
	if gotAccept != "application/vnd.github+json" || gotAuth != "" {
		t.Errorf("Accept = %q, Authorization = %q (want the JSON media type, no auth)", gotAccept, gotAuth)
	}
	if len(rels) != 2 || rels[0].Tag != "v1.0.25.3-rc1" || rels[1].Name != "v1.0.25.3-dev.4.gabcdef0" {
		t.Fatalf("releases = %+v", rels)
	}
	if a := rels[0].Assets; len(a) != 1 || a[0].Name != "release.json" || !strings.HasSuffix(a[0].URL, "/release.json") {
		t.Fatalf("assets = %+v", a)
	}
	if rels[0].HTMLURL != "https://github.com/pqvolt/pqvolt/releases/tag/v1.0.25.3-rc1" || rels[1].HTMLURL != "" {
		t.Fatalf("html_url = %q, %q", rels[0].HTMLURL, rels[1].HTMLURL)
	}
}

// L3 (rc1 review): the release page is kept only when it is exactly
// https://github.com/<repo>/releases/tag/<tag>.
func TestReleasePage(t *testing.T) {
	const ok = "https://github.com/pqvolt/pqvolt/releases/tag/v1.0.25.3-rc1"
	if got := releasePage("pqvolt/pqvolt", "v1.0.25.3-rc1", ok); got != ok {
		t.Fatalf("good page dropped: %q", got)
	}
	for _, u := range []string{
		"",
		"https://evil.example/pqvolt/pqvolt/releases/tag/v1.0.25.3-rc1",
		"http://github.com/pqvolt/pqvolt/releases/tag/v1.0.25.3-rc1",
		"https://github.com/evil/pqvolt/releases/tag/v1.0.25.3-rc1",
		"https://github.com/pqvolt/pqvolt/releases/tag/v1.0.25.3-rc2",
		ok + "/../../../x",
		ok + "?x=1",
		"https://github.com.evil.example/pqvolt/pqvolt/releases/tag/v1.0.25.3-rc1",
		"javascript:alert(1)",
	} {
		if got := releasePage("pqvolt/pqvolt", "v1.0.25.3-rc1", u); got != "" {
			t.Errorf("%q kept as %q", u, got)
		}
	}
}

func TestGitHubReleasesErrors(t *testing.T) {
	for _, tt := range []struct {
		status int
		want   string
	}{
		{http.StatusForbidden, "rate limit"},
		{http.StatusNotFound, "404"},
		{http.StatusInternalServerError, "500"},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(tt.status)
		}))
		gh := &GitHub{API: srv.URL, Repo: "pqvolt/pqvolt", Client: srv.Client()}
		_, err := gh.Releases(context.Background())
		srv.Close()
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("status %d: err = %v, want %q", tt.status, err, tt.want)
		}
	}
}

func TestGitHubDownload(t *testing.T) {
	body := bytes.Repeat([]byte("x"), 100)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/pqvolt/pqvolt/releases/download/v1/redirect":
			http.Redirect(w, r, "/pqvolt/pqvolt/releases/download/v1/file", http.StatusFound)
		case "/pqvolt/pqvolt/releases/download/v1/file":
			_, _ = w.Write(body)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	gh := &GitHub{API: srv.URL, Repo: "pqvolt/pqvolt", Client: srv.Client(), DownloadPrefix: srv.URL + "/pqvolt/pqvolt/releases/download/"}
	ctx := context.Background()

	var buf bytes.Buffer
	if err := gh.Download(ctx, srv.URL+"/pqvolt/pqvolt/releases/download/v1/redirect", 100, &buf); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf.Bytes(), body) {
		t.Fatal("downloaded body differs")
	}
	if err := gh.Download(ctx, srv.URL+"/pqvolt/pqvolt/releases/download/v1/file", 99, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("size limit: err = %v", err)
	}
	if err := gh.Download(ctx, srv.URL+"/pqvolt/pqvolt/releases/download/v1/missing", 100, &bytes.Buffer{}); err == nil {
		t.Error("404 download did not fail")
	}
	if err := gh.Download(ctx, "https://example.com/pqvolt/pqvolt/releases/download/v1/file", 100, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "not a release download URL") {
		t.Errorf("foreign URL: err = %v", err)
	}
}

func TestNewGitHubDefaults(t *testing.T) {
	gh := NewGitHub()
	if gh.API != "https://api.github.com" || gh.Repo != "pqvolt/pqvolt" ||
		gh.DownloadPrefix != "https://github.com/pqvolt/pqvolt/releases/download/" {
		t.Fatalf("defaults = %+v", gh)
	}
}

func TestHTTPSOnlyRedirect(t *testing.T) {
	req := func(u string) *http.Request {
		r, err := http.NewRequest(http.MethodGet, u, nil)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	for _, u := range []string{"https://objects.githubusercontent.com/x", "https://release-assets.githubusercontent.com/x?sig=1", "https://github.com/pqvolt/pqvolt/releases/download/v1/x"} {
		if err := httpsOnlyRedirect(req(u), []*http.Request{req("https://github.com/a")}); err != nil {
			t.Errorf("%s refused: %v", u, err)
		}
	}
	// L3 (rc1 review): only GitHub's download hosts.
	for _, u := range []string{"https://evil.example/x", "https://githubusercontent.com/x", "https://objects.githubusercontent.com.evil.example/x",
		"https://objects.githubusercontent.com:8443/x", "https://user@objects.githubusercontent.com/x", "https://api.github.com/x", "https://www.github.com/x"} {
		if err := httpsOnlyRedirect(req(u), []*http.Request{req("https://github.com/a")}); err == nil {
			t.Errorf("redirect to %s followed", u)
		}
	}
	if err := httpsOnlyRedirect(req("http://objects.githubusercontent.com/x"), []*http.Request{req("https://github.com/a")}); err == nil {
		t.Error("http redirect followed")
	}
	via := make([]*http.Request, 5)
	if err := httpsOnlyRedirect(req("https://github.com/y"), via); err == nil {
		t.Error("sixth redirect followed")
	}
}

// Download takes only <prefix><tag>/<name>: no dot segments, encoded
// characters, extra path segments, query or fragment that could move the
// request out of the release's download path.
func TestGitHubDownloadRefusesPathTricks(t *testing.T) {
	hit := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		_, _ = w.Write([]byte("x"))
	}))
	defer srv.Close()
	prefix := srv.URL + "/pqvolt/pqvolt/releases/download/"
	gh := &GitHub{API: srv.URL, Repo: "pqvolt/pqvolt", Client: srv.Client(), DownloadPrefix: prefix}
	for _, rest := range []string{
		"../../../evil/repo/releases/download/v1/file",
		"v1/../../../../evil/file",
		"%2e%2e/%2e%2e/evil/file",
		"v1/sub/file",
		"v1/file?x=1",
		"v1/file#frag",
		"v1/..",
		"./file",
		"v1/",
		"file",
	} {
		if err := gh.Download(context.Background(), prefix+rest, 100, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "not a release download URL") {
			t.Errorf("%s: err = %v", rest, err)
		}
	}
	if hit {
		t.Error("a refused URL was requested")
	}
}
