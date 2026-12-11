package selfupdate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"

	"github.com/iluxav/nvolt/pkg/core/release"
	"github.com/iluxav/nvolt/pkg/core/sign"
)

// MaxBinarySize bounds a CLI binary download (today's are ~20-60 MB).
const MaxBinarySize = 512 << 20

// Updater finds the release a binary may update to.
type Updater struct {
	Source Source
	// Keys: the family's trusted release-signing keys (KeysFor; tests
	// inject their own).
	Keys     []sign.PublicKey
	Current  release.Build
	Family   release.Family
	Setting  release.Channel // stable or rc (release family)
	Platform string          // <goos>-<goarch>
	Variant  string          // plain, no-pkcs11-static, tpm-static
	// Pick, when set, chooses the file to pull from a verified release.json
	// instead of the CLI binary of Platform and Variant (the apps:
	// release.Manifest.AppAsset).
	Pick func(m *release.Manifest) (release.Asset, error)
}

// Plan is the answer to "what would self-update pull".
type Plan struct {
	Current release.Build
	Family  release.Family
	Channel release.Channel // effective: dev, or the setting
	// Set when an update is available (its release.json signature verified).
	Release  Release
	Manifest *release.Manifest
	Asset    release.Asset // the CLI binary from release.json (name + sha256)
	AssetURL string        // its download URL
	// Newer releases that could not be used, with why.
	Skipped []string
}

// UpdateAvailable reports whether the plan has a release to pull.
func (p *Plan) UpdateAvailable() bool { return p != nil && p.Manifest != nil }

// Check lists the releases and walks those of a channel this binary follows
// that can be newer, newest tag first (release.CompareTags). For each it
// downloads release.json and release.json.sig and checks them with
// release.VerifyWithKeys (the signature with u.Keys BEFORE release.json is
// read, then that it is for that very release). The first verified release
// that is a candidate (release.Candidates: strictly higher build) and has a
// file to pull (the CLI binary of Platform and Variant, or Pick) is the
// update; nothing older is read.
//
// Fail closed for what it would install: a release with a release.json that
// does not verify (no or a bad signature, or a signed release.json of
// another release), met before any release verified, is an error for the
// whole check, never a fall back to an older release. Once a newer release
// has verified, an older one that does not verify (signed with a rotated-out
// key, say) can never be the update and is listed in Plan.Skipped (M3 of the
// rc1 review). A release without release.json (not signed yet: the signer
// uploads release.json.sig first; or published before self-update existed)
// or without this platform/variant is listed in Plan.Skipped too.
func (u *Updater) Check(ctx context.Context) (*Plan, error) {
	if len(u.Keys) == 0 {
		return nil, errors.New("self-update: no trusted release-signing key")
	}
	rels, err := u.Source.Releases(ctx)
	if err != nil {
		return nil, err
	}
	plan := &Plan{Current: u.Current, Family: u.Family, Channel: release.Effective(u.Family, u.Setting)}
	seen := map[string]bool{}
	var todo []Release
	for _, r := range rels {
		if r.Draft || seen[r.Tag] {
			continue
		}
		seen[r.Tag] = true
		ch, base, ok := release.ParseTag(r.Tag)
		if !ok || !release.Follows(u.Family, u.Setting, ch) {
			continue
		}
		if ch != release.Dev && release.CompareBase(base, u.Current.Base) < 0 {
			continue // an older base can hold no newer build
		}
		todo = append(todo, r)
	}
	sort.SliceStable(todo, func(i, j int) bool { return release.CompareTags(todo[i].Tag, todo[j].Tag) > 0 })
	pick := u.Pick
	if pick == nil {
		pick = func(m *release.Manifest) (release.Asset, error) { return m.CLIAsset(u.Platform, u.Variant) }
	}
	newestVerified := ""
	for _, r := range todo {
		if _, ok := r.Asset(release.ManifestName); !ok {
			plan.Skipped = append(plan.Skipped, r.Tag+": no release.json (not signed yet, or published before self-update existed)")
			continue
		}
		m, err := u.manifest(ctx, r)
		if err != nil {
			if newestVerified == "" {
				return nil, fmt.Errorf("release %s: %w; not updating", r.Tag, err)
			}
			plan.Skipped = append(plan.Skipped, fmt.Sprintf("%s: %v (older than %s, which verified)", r.Tag, err, newestVerified))
			continue
		}
		if newestVerified == "" {
			newestVerified = r.Tag
		}
		if len(release.Candidates(u.Current, u.Family, u.Setting, []*release.Manifest{m})) == 0 {
			continue // not newer than this build
		}
		a, err := pick(m)
		if err != nil {
			plan.Skipped = append(plan.Skipped, fmt.Sprintf("%s: %s", r.Tag, err))
			continue
		}
		ra, ok := r.Asset(a.Name)
		if !ok {
			plan.Skipped = append(plan.Skipped, fmt.Sprintf("%s: release.json lists %s but the release has no such file", r.Tag, a.Name))
			continue
		}
		plan.Release, plan.Manifest, plan.Asset, plan.AssetURL = r, m, a, ra.URL
		return plan, nil
	}
	return plan, nil
}

// manifest downloads r's release.json and release.json.sig and verifies
// them (release.VerifyWithKeys).
func (u *Updater) manifest(ctx context.Context, r Release) (*release.Manifest, error) {
	mj, _ := r.Asset(release.ManifestName)
	sj, ok := r.Asset(release.SigName)
	if !ok {
		return nil, fmt.Errorf("%w: the release has no %s", release.ErrBadReleaseSig, release.SigName)
	}
	var buf, sig bytes.Buffer
	if err := u.Source.Download(ctx, mj.URL, release.MaxManifestSize, &buf); err != nil {
		return nil, err
	}
	if err := u.Source.Download(ctx, sj.URL, release.MaxSigSize, &sig); err != nil {
		return nil, err
	}
	return release.VerifyWithKeys(u.Keys, buf.Bytes(), sig.Bytes(), u.Family, r.Tag)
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

// SEHelperName is the macOS Secure Enclave helper install.sh puts next to
// pqvolt (release asset pqvolt-se-darwin-<arch>, release.KindHelper).
const SEHelperName = "pqvolt-se"

// Result says what Apply replaced and what it left alone.
type Result struct {
	Replaced []string // the paths replaced, exe last
	Notes    []string // files next to exe that were left as they were, and why
}

// Apply downloads plan's binary next to exe, checks its sha256 against the
// signed release.json (Check) and replaces exe with it (Unix: one atomic
// rename; Windows: the running exe is renamed aside to <exe>.old first).
//
// It also replaces what the release installed next to exe, and nothing
// else (U16, rc1):
//   - Windows: the other name of the pqvolt.exe / nvolt.exe pair, but only
//     when it is byte-identical to exe (install.sh's copy); it gets the same
//     new bytes. Any other file of that name is left alone (Result.Notes).
//   - macOS: pqvolt-se, when a regular file of that name is there: the
//     release's helper for exe's platform (release.json's sha256 and size,
//     the same verification as exe). A symlink, or a release without a
//     helper, leaves it alone (Result.Notes).
//
// All files are downloaded and verified before any is replaced, and they
// are replaced all or nothing (replaceAll: exe last; a failure puts back the
// ones already replaced). Nothing is downloaded when exe's directory is not
// writable; on any failure every file is left as it was and the temporary
// files removed.
func Apply(ctx context.Context, src Source, plan *Plan, exe string) (*Result, error) {
	return apply(ctx, src, plan, exe, runtime.GOOS)
}

// extra is one more file to replace: from the release (asset/url) or, with
// copyOfExe, the new exe's bytes.
type extra struct {
	target    string
	asset     release.Asset
	url       string
	copyOfExe bool
}

func apply(ctx context.Context, src Source, plan *Plan, exe, goos string) (*Result, error) {
	if !plan.UpdateAvailable() {
		return nil, errors.New("no update to apply")
	}
	dir := filepath.Dir(exe)
	if err := CheckWritable(dir); err != nil {
		return nil, err
	}
	// Lstat: exe must be the resolved binary (Executable), not a symlink,
	// which the rename would replace instead of its target. The new file gets
	// exactly the old one's permission bits.
	mode, err := regularMode(exe)
	if err != nil {
		return nil, fmt.Errorf("the binary to replace: %w", err)
	}
	extras, notes, err := companions(plan, exe, goos)
	if err != nil {
		return nil, err
	}

	var tmps []string
	defer func() {
		for _, t := range tmps {
			_ = os.Remove(t) // gone already when it was renamed into place
		}
	}()
	// newTemp downloads/copies one file into a temporary file in dir, with mode.
	newTemp := func(mode fs.FileMode, fill func(w io.Writer) error) (string, error) {
		tmp, err := os.CreateTemp(dir, ".pqvolt-update-*")
		if err != nil {
			return "", fmt.Errorf("%w: %v", ErrNotWritable, err)
		}
		tmps = append(tmps, tmp.Name())
		if err := fill(tmp); err != nil {
			_ = tmp.Close()
			return "", err
		}
		if err := tmp.Sync(); err != nil {
			_ = tmp.Close()
			return "", err
		}
		if err := tmp.Close(); err != nil {
			return "", err
		}
		return tmp.Name(), os.Chmod(tmp.Name(), mode)
	}

	exeNew, err := newTemp(mode, func(w io.Writer) error {
		return DownloadVerified(ctx, src, plan, MaxBinarySize, w)
	})
	if err != nil {
		return nil, err
	}
	var items []swap
	for _, x := range extras {
		xmode, err := regularMode(x.target)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", x.target, err)
		}
		var p string
		if x.copyOfExe {
			p, err = newTemp(xmode, func(w io.Writer) error { return copyFile(w, exeNew) })
		} else {
			p, err = newTemp(xmode, func(w io.Writer) error {
				return downloadAsset(ctx, src, x.asset, x.url, MaxBinarySize, w)
			})
		}
		if err != nil {
			return nil, err
		}
		items = append(items, swap{p, x.target})
	}
	items = append(items, swap{exeNew, exe})
	if err := replaceAll(items, goos); err != nil {
		if len(items) == 1 {
			return nil, fmt.Errorf("replacing %s: %w", exe, err)
		}
		return nil, err
	}
	res := &Result{Notes: notes}
	for _, it := range items {
		res.Replaced = append(res.Replaced, it.target)
	}
	return res, nil
}

// companions lists the files next to exe that the release installed and
// Apply replaces with it (see Apply), and notes for the ones it leaves.
func companions(plan *Plan, exe, goos string) ([]extra, []string, error) {
	dir := filepath.Dir(exe)
	var out []extra
	var notes []string
	switch goos {
	case "windows":
		other := windowsAliasOf(filepath.Base(exe))
		if other == "" {
			break
		}
		p := filepath.Join(dir, other)
		fi, err := os.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) {
			break
		}
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", p, err)
		}
		if !fi.Mode().IsRegular() {
			notes = append(notes, fmt.Sprintf("left %s as it is: not a regular file", p))
			break
		}
		same, err := sameContent(exe, p)
		if err != nil {
			return nil, nil, err
		}
		if !same {
			notes = append(notes, fmt.Sprintf("left %s as it is: it is not a copy of %s (install.sh makes one; this is another file)", p, filepath.Base(exe)))
			break
		}
		out = append(out, extra{target: p, copyOfExe: true})
	case "darwin":
		p := filepath.Join(dir, SEHelperName)
		fi, err := os.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) {
			break
		}
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", p, err)
		}
		if !fi.Mode().IsRegular() {
			notes = append(notes, fmt.Sprintf("left %s as it is: not a regular file (a symlink to your own build?), so not the one install.sh installed", p))
			break
		}
		a, found, err := plan.Manifest.HelperAsset(plan.Asset.Platform)
		if err != nil {
			return nil, nil, err
		}
		if !found {
			notes = append(notes, fmt.Sprintf("left %s as it is: release %s has no Secure Enclave helper for %s", p, plan.Manifest.Release, plan.Asset.Platform))
			break
		}
		ra, ok := plan.Release.Asset(a.Name)
		if !ok {
			return nil, nil, fmt.Errorf("release %s: release.json lists %s but the release has no such file; not updating", plan.Manifest.Release, a.Name)
		}
		out = append(out, extra{target: p, asset: a, url: ra.URL})
	}
	return out, notes, nil
}

// regularMode is p's permission bits; p must be a regular file (Lstat: not
// a symlink).
func regularMode(p string) (fs.FileMode, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return 0, err
	}
	if !fi.Mode().IsRegular() {
		return 0, fmt.Errorf("%s is not a regular file; not replacing it", p)
	}
	return fi.Mode().Perm(), nil
}

// sameContent reports whether files a and b hold the same bytes.
func sameContent(a, b string) (bool, error) {
	ha, err := fileSHA256(a)
	if err != nil {
		return false, err
	}
	hb, err := fileSHA256(b)
	if err != nil {
		return false, err
	}
	return ha == hb, nil
}

func fileSHA256(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("reading %s: %w", p, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func copyFile(w io.Writer, p string) error {
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(w, f)
	return err
}

// DownloadVerified streams plan's file into w and checks it against the
// signed release.json (Check): the size there must be in (0, max], the
// download may not be larger, and its byte count and sha256 must be exactly
// the listed ones. On an error w holds unchecked bytes: the caller discards
// them.
func DownloadVerified(ctx context.Context, src Source, plan *Plan, max int64, w io.Writer) error {
	if !plan.UpdateAvailable() {
		return errors.New("no update to download")
	}
	return downloadAsset(ctx, src, plan.Asset, plan.AssetURL, max, w)
}

// downloadAsset streams a (from a signed release.json) from url into w and
// checks its size and sha256 (see DownloadVerified).
func downloadAsset(ctx context.Context, src Source, a release.Asset, url string, max int64, w io.Writer) error {
	if a.Size <= 0 || a.Size > max {
		return fmt.Errorf("%s: size %d in release.json is out of range", a.Name, a.Size)
	}
	h := sha256.New()
	cw := &countWriter{}
	if err := src.Download(ctx, url, a.Size, io.MultiWriter(w, h, cw)); err != nil {
		return err
	}
	if cw.n != a.Size {
		return fmt.Errorf("%s: %d bytes downloaded, release.json says %d; not installing it", a.Name, cw.n, a.Size)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != a.SHA256 {
		return fmt.Errorf("%s: sha256 %s does not match release.json (%s); not installing it", a.Name, got, a.SHA256)
	}
	return nil
}

type countWriter struct{ n int64 }

func (c *countWriter) Write(p []byte) (int, error) { c.n += int64(len(p)); return len(p), nil }
