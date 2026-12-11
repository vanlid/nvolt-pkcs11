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
	"sort"
)

// MaxBinarySize bounds a CLI binary download (today's are ~20-60 MB).
const MaxBinarySize = 512 << 20

// ManifestName is the release asset self-update reads.
const ManifestName = "release.json"

// Updater finds the release a binary may update to.
type Updater struct {
	Source   Source
	Verifier Verifier
	Current  Build
	Family   Family
	Setting  Channel // stable or rc (release family)
	Platform string  // <goos>-<goarch>
	Variant  string  // plain, no-pkcs11-static, tpm-static
}

// Plan is the answer to "what would self-update pull".
type Plan struct {
	Current Build
	Family  Family
	Channel Channel // effective: dev, or the setting
	// Set when an update is available (its release.json attestation verified).
	Release  Release
	Manifest *Manifest
	Asset    Asset  // the CLI binary from release.json (name + sha256)
	AssetURL string // its download URL
	// Newer releases that could not be used, with why.
	Skipped []string
}

// UpdateAvailable reports whether the plan has a release to pull.
func (p *Plan) UpdateAvailable() bool { return p != nil && p.Manifest != nil }

type candidate struct {
	rel Release
	m   *Manifest
	raw []byte
}

// Check lists the releases, reads the release.json of each release of a
// channel this binary follows (Follows) that can be newer, and picks the
// newest build above the current one that has a binary of this platform and
// variant (a promoted stable wins over the rc of the same build). Newer
// releases that do not qualify are listed in Plan.Skipped. The pick's
// release.json must carry a valid attestation (Verifier): a failure there is
// an error, never a fall back to an older release.
func (u *Updater) Check(ctx context.Context) (*Plan, error) {
	if u.Verifier == nil {
		return nil, errors.New("self-update: no attestation verifier")
	}
	rels, err := u.Source.Releases(ctx)
	if err != nil {
		return nil, err
	}
	plan := &Plan{Current: u.Current, Family: u.Family, Channel: Effective(u.Family, u.Setting)}
	seen := map[string]bool{}
	var cands []candidate
	for _, r := range rels {
		if r.Draft || seen[r.Tag] {
			continue
		}
		seen[r.Tag] = true
		ch, base, ok := ParseTag(r.Tag)
		if !ok || !Follows(u.Family, u.Setting, ch) {
			continue
		}
		if ch != Dev {
			if b, err := parseBase(base); err != nil || compareBase(b, u.Current.base) < 0 {
				continue // an older base can hold no newer build
			}
		}
		m, raw, why := u.manifest(ctx, r)
		if why != "" {
			plan.Skipped = append(plan.Skipped, fmt.Sprintf("%s: %s", r.Tag, why))
			continue
		}
		if Compare(m.Build, u.Current) > 0 {
			cands = append(cands, candidate{r, m, raw})
		}
	}
	sort.SliceStable(cands, func(i, j int) bool {
		if c := Compare(cands[i].m.Build, cands[j].m.Build); c != 0 {
			return c > 0
		}
		return cands[i].m.Channel == Stable && cands[j].m.Channel != Stable
	})
	for _, c := range cands {
		a, err := c.m.CLIAsset(u.Platform, u.Variant)
		if err != nil {
			plan.Skipped = append(plan.Skipped, fmt.Sprintf("%s: %s", c.rel.Tag, err))
			continue
		}
		ra, ok := c.rel.Asset(a.Name)
		if !ok {
			plan.Skipped = append(plan.Skipped, fmt.Sprintf("%s: release.json lists %s but the release has no such file", c.rel.Tag, a.Name))
			continue
		}
		sum := sha256.Sum256(c.raw)
		if err := u.Verifier.Verify(ctx, hex.EncodeToString(sum[:]), ManifestWant(c.m)); err != nil {
			return nil, fmt.Errorf("release %s: release.json: %w; not updating", c.rel.Tag, err)
		}
		plan.Release, plan.Manifest, plan.Asset, plan.AssetURL = c.rel, c.m, a, ra.URL
		return plan, nil
	}
	return plan, nil
}

func (u *Updater) manifest(ctx context.Context, r Release) (*Manifest, []byte, string) {
	mj, ok := r.Asset(ManifestName)
	if !ok {
		return nil, nil, "no release.json (published before self-update existed)"
	}
	var buf bytes.Buffer
	if err := u.Source.Download(ctx, mj.URL, MaxManifestSize, &buf); err != nil {
		return nil, nil, err.Error()
	}
	m, err := ParseManifest(buf.Bytes())
	if err != nil {
		return nil, nil, err.Error()
	}
	if m.Release != r.Tag {
		return nil, nil, fmt.Sprintf("its release.json is for %s", m.Release)
	}
	return m, buf.Bytes(), ""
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

// Apply checks the attestation of plan's binary (built once on develop at
// the release's commit: BinaryWant), downloads it next to exe, checks its
// sha256 against release.json and replaces exe with it (Unix: one atomic
// rename; Windows: the running exe is renamed aside to <exe>.old first).
// Nothing is downloaded when exe's directory is not writable or the
// attestation does not verify; on any failure exe is left as it was and the
// temporary file removed.
func Apply(ctx context.Context, src Source, ver Verifier, plan *Plan, exe string) error {
	if !plan.UpdateAvailable() {
		return errors.New("no update to apply")
	}
	if ver == nil {
		return errors.New("self-update: no attestation verifier")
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
	if err := ver.Verify(ctx, plan.Asset.SHA256, BinaryWant(plan.Manifest)); err != nil {
		return fmt.Errorf("%s: %w; not installing it", plan.Asset.Name, err)
	}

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
