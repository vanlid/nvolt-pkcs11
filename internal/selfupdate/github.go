package selfupdate

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// downloadPathRE is what may follow DownloadPrefix: exactly <tag>/<name>,
// plain characters only (no %-escapes, query, fragment or extra segments).
// "." and ".." segments are refused separately.
var downloadPathRE = regexp.MustCompile(`^([A-Za-z0-9._+-]+)/([A-Za-z0-9._+-]+)$`)

// releaseDownloadPath reports whether url is <prefix><tag>/<name>.
func releaseDownloadPath(prefix, url string) bool {
	if prefix == "" || !strings.HasPrefix(url, prefix) {
		return false
	}
	m := downloadPathRE.FindStringSubmatch(strings.TrimPrefix(url, prefix))
	if m == nil {
		return false
	}
	for _, seg := range m[1:] {
		if seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// Repo is the GitHub repository pqvolt releases are published in.
const Repo = "pqvolt/pqvolt"

// Release is one GitHub release (the fields self-update needs).
type Release struct {
	Tag        string
	Name       string
	Draft      bool
	Prerelease bool
	HTMLURL    string
	Assets     []ReleaseAsset
}

// ReleaseAsset is one file of a GitHub release.
type ReleaseAsset struct {
	Name string
	URL  string // browser_download_url
	Size int64
}

// Asset returns the release's asset with that name.
func (r Release) Asset(name string) (ReleaseAsset, bool) {
	for _, a := range r.Assets {
		if a.Name == name {
			return a, true
		}
	}
	return ReleaseAsset{}, false
}

// Source lists releases and downloads their files. GitHub is the real one;
// tests inject their own.
type Source interface {
	Releases(ctx context.Context) ([]Release, error)
	// Download writes the file at url to w, failing when it is larger than max.
	Download(ctx context.Context, url string, max int64, w io.Writer) error
}

// GitHub reads releases from the public GitHub REST API without
// authentication (60 requests per hour per IP; one check uses one request
// plus the downloads, which are not API calls).
type GitHub struct {
	API  string // https://api.github.com
	Repo string // owner/name
	// DownloadPrefix: Download refuses any URL that does not start with it
	// (https://github.com/<Repo>/releases/download/); GitHub then redirects to
	// its asset storage.
	DownloadPrefix string
	Client         *http.Client
}

// NewGitHub is the client for pqvolt's public releases.
func NewGitHub() *GitHub {
	return &GitHub{
		API:            "https://api.github.com",
		Repo:           Repo,
		DownloadPrefix: "https://github.com/" + Repo + "/releases/download/",
		Client:         &http.Client{Timeout: 15 * time.Minute, CheckRedirect: httpsOnlyRedirect},
	}
}

// httpsOnlyRedirect follows at most 5 redirects, all to https URLs (GitHub
// redirects downloads to its asset storage; never to plain http).
func httpsOnlyRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return fmt.Errorf("stopped after %d redirects", len(via))
	}
	if req.URL.Scheme != "https" {
		return fmt.Errorf("refusing a redirect to %s (not https)", req.URL.Redacted())
	}
	return nil
}

const maxReleasesJSON = 16 << 20

type ghRelease struct {
	TagName    string `json:"tag_name"`
	Name       string `json:"name"`
	Draft      bool   `json:"draft"`
	Prerelease bool   `json:"prerelease"`
	HTMLURL    string `json:"html_url"`
	Assets     []struct {
		Name string `json:"name"`
		URL  string `json:"browser_download_url"`
		Size int64  `json:"size"`
	} `json:"assets"`
}

// Releases lists the newest 100 releases (one page; far more than the
// release cadence needs).
func (g *GitHub) Releases(ctx context.Context) ([]Release, error) {
	url := strings.TrimSuffix(g.API, "/") + "/repos/" + g.Repo + "/releases?per_page=100"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	resp, err := g.client().Do(req)
	if err != nil {
		return nil, fmt.Errorf("listing releases of %s: %w", g.Repo, err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests:
		return nil, fmt.Errorf("listing releases of %s: HTTP %d (GitHub API rate limit for unauthenticated requests; try again later)", g.Repo, resp.StatusCode)
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("listing releases of %s: HTTP %d", g.Repo, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxReleasesJSON+1))
	if err != nil {
		return nil, fmt.Errorf("listing releases of %s: %w", g.Repo, err)
	}
	if len(b) > maxReleasesJSON {
		return nil, fmt.Errorf("listing releases of %s: response larger than %d bytes", g.Repo, maxReleasesJSON)
	}
	var raw []ghRelease
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, fmt.Errorf("listing releases of %s: %w", g.Repo, err)
	}
	out := make([]Release, 0, len(raw))
	for _, r := range raw {
		rel := Release{Tag: r.TagName, Name: r.Name, Draft: r.Draft, Prerelease: r.Prerelease, HTMLURL: r.HTMLURL}
		for _, a := range r.Assets {
			rel.Assets = append(rel.Assets, ReleaseAsset{Name: a.Name, URL: a.URL, Size: a.Size})
		}
		out = append(out, rel)
	}
	return out, nil
}

// Download fetches a release file (following GitHub's redirect to its asset
// storage) into w.
func (g *GitHub) Download(ctx context.Context, url string, max int64, w io.Writer) error {
	if !releaseDownloadPath(g.DownloadPrefix, url) {
		return fmt.Errorf("%s is not a release download URL of %s", url, g.Repo)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/octet-stream")
	resp, err := g.client().Do(req)
	if err != nil {
		return fmt.Errorf("downloading %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("downloading %s: HTTP %d", url, resp.StatusCode)
	}
	if resp.ContentLength > max {
		return fmt.Errorf("downloading %s: larger than %d bytes", url, max)
	}
	n, err := io.Copy(w, io.LimitReader(resp.Body, max+1))
	if err != nil {
		return fmt.Errorf("downloading %s: %w", url, err)
	}
	if n > max {
		return fmt.Errorf("downloading %s: larger than %d bytes", url, max)
	}
	return nil
}

func (g *GitHub) client() *http.Client {
	if g.Client != nil {
		return g.Client
	}
	return http.DefaultClient
}
