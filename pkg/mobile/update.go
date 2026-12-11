package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/iluxav/nvolt/internal/selfupdate"
	"github.com/iluxav/nvolt/pkg/core/release"
)

// App updates (rc3 item 1, "one model for CLI/Android/iOS"): the apps ask
// the same question as `pqvolt self-update --check`, with the same code
// (internal/selfupdate over pkg/core/release): list pqvolt/pqvolt's
// releases, and for each release of a channel the app follows that can be
// newer, verify release.json.sig with the family's compiled-in keys BEFORE
// release.json is read, then pick a strictly higher build (never a
// downgrade, never across families). Releases are read newest first: a
// release.json that does not verify, met before any release verified, fails
// the whole check (nothing older is tried); below a verified one it is only
// listed as skipped.
//
// The app's identity (family, base, build, commit) comes from its build
// config; the channel (stable or rc, release family only) is the app's
// setting. Only the user's tap starts a check: no background checks.

// App platforms.
const (
	UpdatePlatformAndroid = "android"
	UpdatePlatformIOS     = "ios"
)

// MaxAppSize bounds an app download (today's APK is ~40 MB).
const MaxAppSize = 512 << 20

// updateTimeout bounds one check or download.
const updateTimeout = 10 * time.Minute

// Seams for tests: the release source and the trusted keys.
var (
	newUpdateSource = func() selfupdate.Source { return selfupdate.NewGitHub() }
	updateKeys      = release.KeysFor
)

// updateInfo is CheckUpdate's answer (JSON).
type updateInfo struct {
	Current   string `json:"current"` // v1.0.25.3 (build 5, gabc1234)
	Family    string `json:"family"`
	Channel   string `json:"channel"` // effective: dev, or the setting
	Available bool   `json:"available"`
	// Set when Available.
	Release    string `json:"release,omitempty"` // the tag, e.g. v1.0.25.3-rc2
	Version    string `json:"version,omitempty"` // its build, e.g. v1.0.25.3 (build 7, g1234567)
	Asset      string `json:"asset,omitempty"`   // pqvolt-android.apk / pqvolt-ios.ipa
	SHA256     string `json:"sha256,omitempty"`
	Size       int64  `json:"size,omitempty"`
	URL        string `json:"url,omitempty"`         // its download URL (github.com/pqvolt/pqvolt/releases/download/...)
	ReleaseURL string `json:"release_url,omitempty"` // the release page
	// Newer releases that could not be used, with why.
	Skipped []string `json:"skipped"`
}

// errNotStamped: a local build has no build number/commit from release.yml.
var errNotStamped = errors.New("this app build has no release build number (a local build), so it cannot check for updates; install a release build")

// appUpdater builds the shared Updater for an app of platform.
func appUpdater(platform, family, channel, base, build, commit string) (*selfupdate.Updater, error) {
	var variant string
	switch platform {
	case UpdatePlatformAndroid:
		variant = "signed" // the signer's APK, release-key signed (same signer as the installed app)
	case UpdatePlatformIOS:
		variant = "unsigned" // Sideloadly re-signs the IPA
	default:
		return nil, fmt.Errorf("unknown app platform %q", platform)
	}
	fam := release.Family(family)
	if fam != release.FamilyRelease && fam != release.FamilyDev {
		return nil, fmt.Errorf("unknown app family %q", family)
	}
	setting := release.Stable
	if fam == release.FamilyRelease {
		var err error
		if setting, err = release.ParseChannelSetting(channel); err != nil {
			return nil, err
		}
	}
	if build == "" || build == "0" || commit == "" {
		return nil, errNotStamped
	}
	cur, err := release.ParseBuild(base, build, commit)
	if err != nil {
		return nil, fmt.Errorf("this app's build identity: %w", err)
	}
	keys, err := updateKeys(fam)
	if err != nil {
		return nil, err
	}
	return &selfupdate.Updater{
		Source:  newUpdateSource(),
		Keys:    keys,
		Current: cur,
		Family:  fam,
		Setting: setting,
		Pick:    func(m *release.Manifest) (release.Asset, error) { return m.AppAsset(platform, variant) },
	}, nil
}

// CheckUpdate checks pqvolt/pqvolt's releases for an update of this app.
// platform: android or ios; family: release or dev (the app's build
// config); channel: stable or rc (the app's setting; ignored for the dev
// family); base, build, commit: the app's build identity (e.g. "1.0.25.3",
// "812", the commit hex). Returns JSON {"current","family","channel",
// "available", and when available "release","version","asset","sha256",
// "size","url","release_url"; "skipped":[...]}.
func CheckUpdate(platform, family, channel, base, build, commit string) (string, error) {
	u, err := appUpdater(platform, family, channel, base, build, commit)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), updateTimeout)
	defer cancel()
	plan, err := u.Check(ctx)
	if err != nil {
		return "", err
	}
	info := updateInfo{Current: plan.Current.String(), Family: string(plan.Family), Channel: string(plan.Channel), Skipped: plan.Skipped}
	if info.Skipped == nil {
		info.Skipped = []string{}
	}
	if plan.UpdateAvailable() {
		info.Available = true
		info.Release = plan.Release.Tag
		info.Version = plan.Manifest.Build.String()
		info.Asset = plan.Asset.Name
		info.SHA256 = plan.Asset.SHA256
		info.Size = plan.Asset.Size
		info.URL = plan.AssetURL
		info.ReleaseURL = plan.Release.HTMLURL
	}
	b, err := json.Marshal(info)
	return string(b), err
}

// updateDirName is the folder under the app's cache dir that holds the
// downloaded APK (only one at a time).
const updateDirName = "pqvolt-update"

// DownloadUpdate (Android) checks again (same arguments as CheckUpdate,
// platform android), refuses when the update found is not the one the user
// confirmed (expectSHA256, from CheckUpdate), then streams the signed APK
// into <cacheDir>/pqvolt-update/ (app-private; anything there from an
// earlier download is removed first) and checks its size and sha256 against
// the verified release.json. Returns the APK's path; on any error nothing is
// left behind. Installing it is the app's job (PackageInstaller: the user
// confirms, and Android refuses an APK not signed like the installed app).
func DownloadUpdate(family, channel, base, build, commit, expectSHA256, cacheDir string) (string, error) {
	if expectSHA256 == "" {
		return "", errors.New("no update confirmed: check for updates first")
	}
	if cacheDir == "" || !filepath.IsAbs(cacheDir) {
		return "", fmt.Errorf("cache dir %q is not an absolute path", cacheDir)
	}
	u, err := appUpdater(UpdatePlatformAndroid, family, channel, base, build, commit)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), updateTimeout)
	defer cancel()
	plan, err := u.Check(ctx)
	if err != nil {
		return "", err
	}
	if !plan.UpdateAvailable() {
		return "", errors.New("no update available any more: check for updates again")
	}
	if plan.Asset.SHA256 != strings.ToLower(expectSHA256) {
		return "", fmt.Errorf("the update changed since the check (now %s): check for updates again", plan.Release.Tag)
	}
	dir := filepath.Join(cacheDir, updateDirName)
	if err := os.RemoveAll(dir); err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(dir, ".download-*")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := selfupdate.DownloadVerified(ctx, u.Source, plan, MaxAppSize, tmp); err != nil {
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	// The asset name is a plain file name (ParseManifest checked it).
	final := filepath.Join(dir, plan.Asset.Name)
	if err := os.Rename(tmpName, final); err != nil {
		return "", err
	}
	ok = true
	return final, nil
}
