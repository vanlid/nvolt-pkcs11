package cli

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"testing"

	"github.com/iluxav/nvolt/internal/keyprovider"
	"github.com/iluxav/nvolt/internal/testhome"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/core/trust"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
	"github.com/iluxav/nvolt/pkg/types"
)

// sHome is one test machine: its own home directory (~/.nvolt) with a
// software identity.
type sHome struct {
	name, dir string
	mi        *types.MachineInfo
}

// newSHome creates a home with a software machine named name (and switches
// to it).
func newSHome(t *testing.T, name string) *sHome {
	t.Helper()
	h := &sHome{name: name, dir: t.TempDir()}
	testhome.Set(t, h.dir)
	mi, err := vault.InitializeMachine(name)
	if err != nil {
		t.Fatal(err)
	}
	h.mi = mi
	return h
}

// reload re-reads the home's machine-info.json (the current home must be h).
func (h *sHome) reload(t *testing.T) {
	t.Helper()
	mi, err := vault.LoadMachineInfo()
	if err != nil {
		t.Fatal(err)
	}
	h.mi = mi
}

// givePQHome gives the current home's machine a software-sealed ML-KEM key
// (what 'machine upgrade' does, without any vault).
func givePQHome(t *testing.T, h *sHome) {
	t.Helper()
	src := &types.KeySource{Source: "software", PQSealer: keyprovider.SealerSoftware}
	s, err := keyprovider.SealerFor(h.mi.ID, src)
	if err != nil {
		t.Fatal(err)
	}
	seed, err := hybrid.GenerateMLKEMSeed()
	if err != nil {
		t.Fatal(err)
	}
	blob, err := seal.SealSeed(s, seed)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := keyprovider.SealedPath(h.mi.ID)
	if err := seal.WriteSealed(p, blob); err != nil {
		t.Fatal(err)
	}
	_, ek, _ := hybrid.NewMLKEMKeyFromSeed(seed)
	h.mi.KeySource = src
	h.mi.PQ = &types.PQInfo{Alg: model.AlgMLKEM, PublicKey: base64.StdEncoding.EncodeToString(ek), Fingerprint: hybrid.Fingerprint(ek), Sealer: keyprovider.SealerSoftware}
	hp, _ := vault.GetHomePaths()
	if err := vault.SaveMachineInfo(hp.MachineInfo, h.mi); err != nil {
		t.Fatal(err)
	}
}

// signingHome: pq key + signing block for the current home h.
func signingHome(t *testing.T, h *sHome) {
	t.Helper()
	givePQHome(t, h)
	if _, err := keyprovider.EnsureSigningInfo(h.mi); err != nil {
		t.Fatal(err)
	}
	h.reload(t)
}

// homeSigner opens the current home's signing key.
func homeSigner(t *testing.T, h *sHome) vaultops.Signer {
	t.Helper()
	priv, err := vault.LoadPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pq, err := keyprovider.LoadPQKey(h.mi.ID)
	if err != nil {
		t.Fatal(err)
	}
	k, err := keyprovider.LoadSigner(h.mi, vault.ClassicalKeyFromDecrypter(priv), pq)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(k.Wipe)
	return vaultops.Signer{MachineID: h.mi.ID, Key: k}
}

// signedFixture is a signed vault (org: a bare remote and one clone per
// home; project: one .nvolt shared by both homes, like one checkout) made
// by "laptop" (genesis member) with the core API, and a second home
// "other" with a pq and signing key that has not joined yet. Nothing is
// pinned. The current home is laptop.
type signedFixture struct {
	t             *testing.T
	org           bool
	laptop, other *sHome
	bare          string
	projDir       string // the cwd: a dir named "app" (org) or the project dir (.nvolt inside)
	project       string // "app" or ""
	vaultID       string
	cur           *sHome
}

func gitTestConfig(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	gitCfg := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(gitCfg, []byte("[user]\n\tname = t\n\temail = t@example.invalid\n[commit]\n\tgpgsign = false\n[init]\n\tdefaultBranch = main\n[gc]\n\tauto = 0\n\tautoDetach = false\n[receive]\n\tautogc = false\n[maintenance]\n\tauto = false\n\tautoDetach = false\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", gitCfg)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
}

// newSignedBareFixture: the homes and the (empty) vault location, no vault.
func newSignedBareFixture(t *testing.T, org bool) *signedFixture {
	t.Helper()
	if org && runtime.GOOS == "windows" {
		t.Skip("org fixture uses shell git")
	}
	gitTestConfig(t)
	f := &signedFixture{t: t, org: org}
	f.other = newSHome(t, "other")
	f.laptop = newSHome(t, "laptop")
	f.cur = f.laptop
	base := t.TempDir()
	if org {
		f.project = "app"
		f.bare = filepath.Join(base, "vault.git")
		gitRun(t, base, "init", "-q", "--bare", f.bare)
		f.projDir = filepath.Join(base, "app")
	} else {
		f.projDir = filepath.Join(base, "proj")
	}
	if err := os.MkdirAll(f.projDir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(f.projDir)
	return f
}

// newSignedFixture: see signedFixture.
func newSignedFixture(t *testing.T, org bool) *signedFixture {
	t.Helper()
	f := newSignedBareFixture(t, org)
	f.as(f.other)
	signingHome(t, f.other)
	f.as(f.laptop)
	signingHome(t, f.laptop)
	if org {
		f.clone(f.laptop)
	} else if err := vault.InitializeVaultDirectory(f.vaultPath()); err != nil {
		t.Fatal(err)
	}
	layout := members.LayoutProject
	if org {
		layout = members.LayoutOrg
	}
	cv := f.cv()
	id, ch, err := vaultops.InitSigned(cv, layout, f.laptop.mi, homeSigner(t, f.laptop))
	if err != nil {
		t.Fatal(err)
	}
	if err := vaultops.Apply(ch); err != nil {
		t.Fatal(err)
	}
	f.vaultID = id
	if org {
		f.gitCommitPush("Create signed vault")
		f.as(f.other)
		f.clone(f.other)
		f.as(f.laptop)
	}
	f.pin()
	return f
}

// newMK is a random master key.
func newMK(t *testing.T) []byte {
	t.Helper()
	mk := make([]byte, 32)
	if _, err := rand.Read(mk); err != nil {
		t.Fatal(err)
	}
	return mk
}

// apply writes signed writes (core) and commits them (org).
func (f *signedFixture) apply(msg string, ws ...vaultops.SignedWrite) {
	f.t.Helper()
	if err := vaultops.Apply(vaultops.Changes{Writes: ws}); err != nil {
		f.t.Fatal(err)
	}
	f.gitCommitPush(msg)
}

// seedEnv creates env with secrets kv as the current home (a member)
// through the core API, and returns its master key.
func (f *signedFixture) seedEnv(env string, kv map[string]string) []byte {
	f.t.Helper()
	mk := newMK(f.t)
	by := homeSigner(f.t, f.cur)
	ws, err := f.open().CreateEnv(env, mk, by, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := vaultops.Apply(vaultops.Changes{Writes: ws}); err != nil {
		f.t.Fatal(err)
	}
	keys := make([]string, 0, len(kv))
	for k := range kv {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []vaultops.SignedWrite
	for _, k := range keys {
		w, err := f.open().PutSecret(env, k, kv[k], mk, by)
		if err != nil {
			f.t.Fatal(err)
		}
		out = append(out, w)
	}
	f.apply("seed "+env, out...)
	return mk
}

// rotateCore rotates env from mk to a new key as the current home.
func (f *signedFixture) rotateCore(env string, mk []byte) []byte {
	f.t.Helper()
	nk := newMK(f.t)
	p, err := f.open().PrepareRotate(env, mk, nk, homeSigner(f.t, f.cur))
	if err != nil {
		f.t.Fatal(err)
	}
	if err := vaultops.ApplyRotations(p); err != nil {
		f.t.Fatal(err)
	}
	f.gitCommitPush("rotate " + env)
	return nk
}

// pullOut runs pull as the current home.
func (f *signedFixture) pullOut(env string) (string, error) {
	f.t.Helper()
	return captureStdout(func() error { return runPull(env, nil, false) })
}

// as switches to home h (environment and cwd).
func (f *signedFixture) as(h *sHome) {
	f.t.Helper()
	testhome.Set(f.t, h.dir)
	f.t.Chdir(f.projDir)
	f.cur = h
}

// clone clones the bare remote into h's ~/.nvolt/orgs/acme/vault.
func (f *signedFixture) clone(h *sHome) {
	f.t.Helper()
	vp := f.vaultPath()
	if err := os.MkdirAll(filepath.Dir(vp), 0o755); err != nil {
		f.t.Fatal(err)
	}
	gitRun(f.t, filepath.Dir(vp), "clone", "-q", f.bare, vp)
}

// vaultPath is the current home's vault path.
func (f *signedFixture) vaultPath() string {
	if !f.org {
		return filepath.Join(f.projDir, ".nvolt")
	}
	hp, _ := vault.GetHomePaths()
	return filepath.Join(hp.Orgs, "acme", "vault")
}

// cv is the core vault of the project (current home).
func (f *signedFixture) cv() vaultops.Vault {
	return vault.CoreVault(vault.GetVaultPaths(f.vaultPath(), f.project))
}

// root is the vault's content root (where machines/ lives).
func (f *signedFixture) root() string {
	return filepath.Dir(vault.GetVaultPaths(f.vaultPath(), "").Machines)
}

// lp is the absolute path of a logical path (relative to the content root).
func (f *signedFixture) abs(lp string) string { return filepath.Join(f.root(), filepath.FromSlash(lp)) }

// plp is the logical path of a project file.
func (f *signedFixture) plp(rel string) string {
	if f.project == "" {
		return rel
	}
	return f.project + "/" + rel
}

// gitCommitPush commits everything in the current home's clone and pushes.
func (f *signedFixture) gitCommitPush(msg string) {
	f.t.Helper()
	if !f.org {
		return
	}
	vp := f.vaultPath()
	gitRun(f.t, vp, "add", "-A")
	gitRun(f.t, vp, "commit", "-q", "-m", msg)
	gitRun(f.t, vp, "push", "-q", "origin", "HEAD")
}

// pin pins the vault ID in the current home's trust store.
func (f *signedFixture) pin() {
	f.t.Helper()
	if err := pinVaultID(f.vaultPath(), f.vaultID); err != nil {
		f.t.Fatal(err)
	}
}

// trustFile is the current home's trust file of the vault.
func (f *signedFixture) trustFile() string {
	f.t.Helper()
	loc, err := vaultLocation(f.vaultPath())
	if err != nil {
		f.t.Fatal(err)
	}
	p, err := vault.TrustPath(loc)
	if err != nil {
		f.t.Fatal(err)
	}
	return p
}

// trustStore loads the current home's trust store.
func (f *signedFixture) trustStore() *trust.Store {
	f.t.Helper()
	tr, err := trust.Load(f.trustFile())
	if err != nil {
		f.t.Fatal(err)
	}
	return tr
}

// open opens the vault with the current home's (pinned) trust store.
func (f *signedFixture) open() *vaultops.Signed {
	f.t.Helper()
	s, err := vaultops.OpenSigned(f.cv(), f.trustStore())
	if err != nil {
		f.t.Fatal(err)
	}
	return s
}

// problems runs VerifyAll as the current home.
func (f *signedFixture) problems() []vaultops.Problem {
	f.t.Helper()
	ps, err := f.open().VerifyAll()
	if err != nil {
		f.t.Fatal(err)
	}
	return ps
}

// assertClean fails on any VerifyAll problem.
func (f *signedFixture) assertClean() {
	f.t.Helper()
	if ps := f.problems(); len(ps) > 0 {
		f.t.Fatalf("VerifyAll: %+v", ps)
	}
}

// redirectGitHub makes `git clone git@github.com:acme/vault.git` (what
// `join acme/vault` clones) clone the fixture's bare remote.
func (f *signedFixture) redirectGitHub() {
	f.t.Helper()
	cfg := os.Getenv("GIT_CONFIG_GLOBAL")
	fh, err := os.OpenFile(cfg, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		f.t.Fatal(err)
	}
	defer fh.Close()
	if _, err := fh.WriteString("[url \"" + f.bare + "\"]\n\tinsteadOf = git@github.com:acme/vault.git\n"); err != nil {
		f.t.Fatal(err)
	}
}

// repoArg is the init/join argument: "acme/vault" (org) or "" (project).
func (f *signedFixture) repoArg() string {
	if f.org {
		return "acme/vault"
	}
	return ""
}

// join runs `join` as the current home with stdin input.
func (f *signedFixture) join(input string, opts initOpts) (string, error) {
	f.t.Helper()
	return withStdin(f.t, input, func() error { return runInit(f.repoArg(), nil, opts) })
}

// joinOther: "other" joins (vault ID given, no prompt) and the current home
// goes back to laptop.
func (f *signedFixture) joinOther() {
	f.t.Helper()
	f.as(f.other)
	if out, err := f.join("", initOpts{vaultID: f.vaultID}); err != nil {
		f.t.Fatalf("join as other: %v\n%s", err, out)
	}
	f.other.reload(f.t)
	f.as(f.laptop)
}

// grant runs `machine grant` as the current home with stdin input. With
// yes (a script) it passes --fingerprint with the code the device shows
// (its own machine info), unless the test set one; with input it answers
// on a terminal (review 25.4 B-M2: piped answers never vouch).
func (f *signedFixture) grant(input, id, env string, yes, readmit bool) (string, error) {
	f.t.Helper()
	if yes && machineGrantFingerprint == "" {
		for _, h := range []*sHome{f.laptop, f.other} {
			if h != nil && h.mi != nil && h.mi.ID == id {
				code, err := vaultops.ApprovalCode(h.mi, true)
				if err != nil {
					f.t.Fatal(err)
				}
				machineGrantFingerprint = code
				defer func() { machineGrantFingerprint = "" }()
			}
		}
	}
	if input != "" {
		stdinIsTerminalForTest(f.t, true)
		defer stdinIsTerminalForTest(f.t, false)
	}
	return withStdin(f.t, input, func() error { return runMachineGrantWith(id, env, "", yes, readmit) })
}

// memberOther: other joins and laptop grants it env (vouch).
func (f *signedFixture) memberOther(env string) {
	f.t.Helper()
	f.joinOther()
	if out, err := f.grant("", f.other.mi.ID, env, true, false); err != nil {
		f.t.Fatalf("grant other: %v\n%s", err, out)
	}
}

// sync pulls the current home's org clone (no-op for a project vault).
func (f *signedFixture) gitPull() {
	f.t.Helper()
	if f.org {
		gitRun(f.t, f.vaultPath(), "pull", "-q")
	}
}

func writeJSONFile(t *testing.T, path string, v any) {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

// assertNoUnverified fails on any VerifyAll problem other than ignored
// membership records (e.g. a vouch superseded by a re-admission).
func (f *signedFixture) assertNoUnverified() {
	f.t.Helper()
	for _, p := range f.problems() {
		if p.Kind != vaultops.ProblemIgnoredRecord {
			f.t.Fatalf("VerifyAll: %+v", p)
		}
	}
}

// loadKeysForTest loads the current home's classical and pq keys.
func loadKeysForTest(t *testing.T) (hybrid.ClassicalKey, hybrid.PQKey) {
	t.Helper()
	priv, err := vault.LoadPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	mi, _ := vault.LoadMachineInfo()
	pq, err := keyprovider.LoadPQKey(mi.ID)
	if err != nil {
		t.Fatal(err)
	}
	return vault.ClassicalKeyFromDecrypter(priv), pq
}
