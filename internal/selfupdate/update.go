package selfupdate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
)

// MaxBinarySize bounds a CLI binary download (today's are ~20-60 MB).
const MaxBinarySize = 512 << 20

// ManifestName is the release asset self-update reads.
const ManifestName = "release.json"

// Updater finds the release a binary may update to.
type Updater struct {
	Source   Source
	Current  Version
	Follow   Channel
	Platform string // <goos>-<goarch>
	Variant  string // plain, no-pkcs11-static, tpm-static
}

// Plan is the answer to "what would self-update pull".
type Plan struct {
	Current Version
	Follow  Channel
	// Set when an update is available.
	Release  Release
	Manifest *Manifest
	Asset    Asset  // the CLI binary from release.json (name + sha256)
	AssetURL string // its download URL
	// Newer allowed releases that could not be used, newest first, with why.
	Skipped []string
}

// UpdateAvailable reports whether the plan has a release to pull.
func (p *Plan) UpdateAvailable() bool { return p != nil && p.Manifest != nil }

// releaseVersion: the tag, or for the rolling dev release (tag "dev") the
// title, which carries the full dev version. Only that release is read by its
// title, and only as a dev version; any other release must be tagged with its
// version.
func releaseVersion(r Release) (Version, bool) {
	if v, err := ParseVersion(r.Tag); err == nil {
		return v, true
	}
	if r.Tag == devReleaseTag {
		if v, err := ParseVersion(r.Name); err == nil && v.Channel == Dev {
			return v, true
		}
	}
	return Version{}, false
}

// devReleaseTag is the tag of the rolling dev release (release.yml).
const devReleaseTag = "dev"

// Check lists the releases and picks the newest one this binary may update
// to (FollowChannel/Allowed) whose release.json names a binary of this
// platform and variant. Newer releases that do not qualify (no release.json:
// published before self-update existed; release.json for another version;
// no build of this variant) are listed in Plan.Skipped and the next older
// one is tried. Only release.json files are downloaded here.
func (u *Updater) Check(ctx context.Context) (*Plan, error) {
	rels, err := u.Source.Releases(ctx)
	if err != nil {
		return nil, err
	}
	byVersion := map[string]Release{}
	var cands []Version
	for _, r := range rels {
		if r.Draft {
			continue
		}
		v, ok := releaseVersion(r)
		if !ok {
			continue
		}
		if _, dup := byVersion[v.String()]; dup {
			continue
		}
		byVersion[v.String()] = r
		cands = append(cands, v)
	}
	plan := &Plan{Current: u.Current, Follow: u.Follow}
	for _, v := range Ranked(u.Current, u.Follow, cands) {
		r := byVersion[v.String()]
		m, asset, url, why := u.inspect(ctx, v, r)
		if why != "" {
			plan.Skipped = append(plan.Skipped, fmt.Sprintf("%s: %s", v, why))
			continue
		}
		plan.Release, plan.Manifest, plan.Asset, plan.AssetURL = r, m, asset, url
		return plan, nil
	}
	return plan, nil
}

func (u *Updater) inspect(ctx context.Context, v Version, r Release) (*Manifest, Asset, string, string) {
	mj, ok := r.Asset(ManifestName)
	if !ok {
		return nil, Asset{}, "", "no release.json (published before self-update existed)"
	}
	var buf bytes.Buffer
	if err := u.Source.Download(ctx, mj.URL, MaxManifestSize, &buf); err != nil {
		return nil, Asset{}, "", err.Error()
	}
	m, err := ParseManifest(buf.Bytes())
	if err != nil {
		return nil, Asset{}, "", err.Error()
	}
	if m.Version.String() != v.String() {
		return nil, Asset{}, "", fmt.Sprintf("its release.json is for %s", m.Version)
	}
	a, err := m.CLIAsset(u.Platform, u.Variant)
	if err != nil {
		return nil, Asset{}, "", err.Error()
	}
	ra, ok := r.Asset(a.Name)
	if !ok {
		return nil, Asset{}, "", fmt.Sprintf("release.json lists %s but the release has no such file", a.Name)
	}
	return m, a, ra.URL, ""
}

// ErrNotWritable: the directory of the running binary cannot be written, so
// it cannot be replaced.
var ErrNotWritable = errors.New("install location is not writable")

// CheckWritable fails with ErrNotWritable when no file can be created in dir.
func CheckWritable(dir string) error {
	f, err := os.CreateTemp(dir, ".pqvolt-write-check-*")
	if err != nil {
		return fmt.Errorf("%w: cannot create a file in %s (%v)\n"+
			"Run self-update as a user that can write there (e.g. sudo pqvolt self-update), or reinstall with install.sh",
			ErrNotWritable, dir, err)
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return nil
}

// Executable is the running binary's real path (symlinks resolved: the
// nvolt alias install.sh makes points at pqvolt).
func Executable() (string, error) {
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(p)
}

// Apply downloads plan's binary next to exe, checks its sha256 against
// release.json and replaces exe with it (Unix: one atomic rename; Windows:
// the running exe is renamed aside to <exe>.old first). Nothing is
// downloaded when exe's directory is not writable; on any failure exe is
// left as it was and the temporary file removed.
func Apply(ctx context.Context, src Source, plan *Plan, exe string) error {
	if !plan.UpdateAvailable() {
		return errors.New("no update to apply")
	}
	dir := filepath.Dir(exe)
	if err := CheckWritable(dir); err != nil {
		return err
	}
	// Lstat: exe must be the resolved binary (Executable), not a symlink,
	// which the rename would replace instead of its target. The new file gets
	// exactly the old one's permission bits.
	fi, err := os.Lstat(exe)
	if err != nil {
		return fmt.Errorf("the binary to replace: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file; not replacing it", exe)
	}
	mode := fi.Mode().Perm()

	tmp, err := os.CreateTemp(dir, ".pqvolt-update-*")
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNotWritable, err)
	}
	tmpName := tmp.Name()
	done := false
	defer func() {
		if !done {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	h := sha256.New()
	if err := src.Download(ctx, plan.AssetURL, MaxBinarySize, io.MultiWriter(tmp, h)); err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != plan.Asset.SHA256 {
		return fmt.Errorf("%s: sha256 %s does not match release.json (%s); not installing it", plan.Asset.Name, got, plan.Asset.SHA256)
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, mode); err != nil {
		return err
	}
	if err := replaceFile(tmpName, exe, runtime.GOOS); err != nil {
		return fmt.Errorf("replacing %s: %w", exe, err)
	}
	done = true
	return nil
}
