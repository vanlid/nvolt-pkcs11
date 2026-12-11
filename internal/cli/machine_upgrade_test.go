package cli

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	nvcrypto "github.com/iluxav/nvolt/internal/crypto"
	"github.com/iluxav/nvolt/internal/keyprovider"
	"github.com/iluxav/nvolt/internal/testhome"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/types"
)

// upgradeFixture is a temp HOME with a software machine ("self") that holds
// v1 wraps in two environments of a vault, next to another RSA machine.
type upgradeFixture struct {
	self      *types.MachineInfo
	other     *types.MachineInfo
	paths     *vault.Paths // project paths (wraps, secrets)
	vaultPath string
	mk        map[string][]byte // env -> master key
}

var upgradeEnvs = []string{"default", "prod"}

func newMachineInFixture(t *testing.T) *types.MachineInfo {
	t.Helper()
	home := t.TempDir()
	testhome.Set(t, home)
	t.Setenv("NVOLT_CONFIG", "")
	self, err := vault.InitializeMachine("self")
	if err != nil {
		t.Fatalf("InitializeMachine: %v", err)
	}
	return self
}

func otherMachine(t *testing.T) *types.MachineInfo {
	t.Helper()
	priv, err := nvcrypto.GenerateRSAKeypair()
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := nvcrypto.EncodePublicKeyPEM(&priv.PublicKey)
	fp, _ := nvcrypto.GenerateFingerprint(&priv.PublicKey)
	return &types.MachineInfo{ID: "other-1", PublicKey: string(pub), Fingerprint: fp, Hostname: "other"}
}

// populateVault adds self + other to the vault rooted at vaultPath (project
// for org vaults, "" for .nvolt) and writes v1 wraps and one secret per env.
func populateVault(t *testing.T, f *upgradeFixture, project string) {
	t.Helper()
	machinesPaths := vault.GetVaultPaths(f.vaultPath, "")
	f.other = otherMachine(t)
	for _, m := range []*types.MachineInfo{f.self, f.other} {
		if err := vault.AddMachineToVault(machinesPaths, m); err != nil {
			t.Fatal(err)
		}
	}
	f.paths = vault.GetVaultPaths(f.vaultPath, project)
	f.mk = map[string][]byte{}
	for _, env := range upgradeEnvs {
		mk := make([]byte, 32)
		if _, err := rand.Read(mk); err != nil {
			t.Fatal(err)
		}
		f.mk[env] = mk
		if err := vault.WrapMasterKeyForMachines(f.paths, env, mk, f.self.ID, true); err != nil {
			t.Fatal(err)
		}
		enc, err := vault.EncryptSecret(mk, "bar-"+env)
		if err != nil {
			t.Fatal(err)
		}
		if err := vault.SaveEncryptedSecret(f.paths, env, "FOO", enc); err != nil {
			t.Fatal(err)
		}
	}
}

// newLocalUpgradeFixture builds a project (.nvolt) vault in the cwd.
func newLocalUpgradeFixture(t *testing.T) *upgradeFixture {
	t.Helper()
	f := &upgradeFixture{self: newMachineInFixture(t)}
	dir := t.TempDir()
	t.Chdir(dir)
	f.vaultPath = filepath.Join(dir, ".nvolt")
	if err := vault.InitializeVaultDirectory(f.vaultPath); err != nil {
		t.Fatal(err)
	}
	populateVault(t, f, "")
	return f
}

func upgrade(t *testing.T, sealer string, force bool) (string, error) {
	t.Helper()
	return captureStdout(func() error { return runMachineUpgrade(sealer, force) })
}

func readJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

func wrapVersionOf(t *testing.T, path string) int {
	t.Helper()
	var head struct {
		Version int `json:"version"`
	}
	readJSON(t, path, &head)
	return head.Version
}

func vaultMachine(t *testing.T, f *upgradeFixture, id string) *types.MachineInfo {
	t.Helper()
	var m types.MachineInfo
	readJSON(t, vault.GetVaultPaths(f.vaultPath, "").GetMachineInfoPath(id), &m)
	return &m
}

// assertUpgraded checks the state a successful upgrade leaves behind.
func assertUpgraded(t *testing.T, f *upgradeFixture) {
	t.Helper()
	m := vaultMachine(t, f, f.self.ID)
	if m.PQ == nil || m.PQ.Alg != model.AlgMLKEM || m.PQ.Sealer != keyprovider.SealerSoftware {
		t.Fatalf("vault machine pq block: %+v", m.PQ)
	}
	if m.PublicKey != f.self.PublicKey {
		t.Fatal("classical public key changed")
	}
	if _, err := os.Stat(filepath.Join(vault.GetVaultPaths(f.vaultPath, "").Machines, model.MarkerFileName)); err != nil {
		t.Fatalf("hybrid marker missing: %v", err)
	}
	home, err := vault.LoadMachineInfo()
	if err != nil {
		t.Fatal(err)
	}
	if home.PQ == nil || home.PQ.PublicKey != m.PQ.PublicKey {
		t.Fatalf("machine-info.json pq %+v != vault pq %+v", home.PQ, m.PQ)
	}
	if home.KeySource == nil || home.KeySource.PQSealer != keyprovider.SealerSoftware {
		t.Fatalf("key_source.pq_sealer: %+v", home.KeySource)
	}
	sp, _ := keyprovider.SealedPath(f.self.ID)
	st, err := os.Stat(sp)
	if err != nil {
		t.Fatalf("sealed file: %v", err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != seal.FileMode {
		t.Fatalf("sealed file mode %v", st.Mode().Perm())
	}
	priv, err := vault.LoadPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pq, err := keyprovider.LoadPQKey(f.self.ID)
	if err != nil || pq == nil {
		t.Fatalf("LoadPQKey: %v %v", pq, err)
	}
	for _, env := range upgradeEnvs {
		if v := wrapVersionOf(t, f.paths.GetWrappedKeyPath(env, f.self.ID)); v != 2 {
			t.Fatalf("%s: own wrap version %d, want 2", env, v)
		}
		if v := wrapVersionOf(t, f.paths.GetWrappedKeyPath(env, f.other.ID)); v != 0 {
			t.Fatalf("%s: other machine's wrap must stay v1, got version %d", env, v)
		}
		got, err := vault.UnwrapMasterKey(f.paths, env, vault.ClassicalKeyFromDecrypter(priv), pq)
		if err != nil || !bytes.Equal(got, f.mk[env]) {
			t.Fatalf("%s: unwrap after upgrade: %v", env, err)
		}
	}
}

func TestUpgradeSoftwareMachine(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	out, err := upgrade(t, "auto", false)
	if err != nil {
		t.Fatalf("upgrade: %v\n%s", err, out)
	}
	assertUpgraded(t, f)
}

// snapshot returns every file under dirs (path -> content).
func snapshot(t *testing.T, dirs ...string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, d := range dirs {
		_ = filepath.Walk(d, func(p string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() || strings.Contains(p, string(filepath.Separator)+".git"+string(filepath.Separator)) {
				return nil
			}
			b, _ := os.ReadFile(p)
			out[p] = string(b)
			return nil
		})
	}
	return out
}

func TestUpgradeIdempotent(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	if out, err := upgrade(t, "auto", false); err != nil {
		t.Fatalf("first upgrade: %v\n%s", err, out)
	}
	hp, _ := vault.GetHomePaths()
	before := snapshot(t, f.vaultPath, hp.Root)
	out, err := upgrade(t, "auto", false)
	if err != nil {
		t.Fatalf("second upgrade: %v\n%s", err, out)
	}
	if !strings.Contains(out, "already upgraded") {
		t.Fatalf("second run must say it is already upgraded, got:\n%s", out)
	}
	after := snapshot(t, f.vaultPath, hp.Root)
	if len(before) != len(after) {
		t.Fatalf("second run changed the file set: %d -> %d files", len(before), len(after))
	}
	for p, b := range before {
		if after[p] != b {
			t.Fatalf("second run changed %s", p)
		}
	}
	assertUpgraded(t, f)
}

// A crashed earlier run left a sealed seed but published nothing: the next
// run must publish THAT key, not generate a second one.
func TestUpgradeReusesExistingSealedSeed(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	s, err := keyprovider.SealerFor(f.self.ID, &types.KeySource{PQSealer: keyprovider.SealerSoftware})
	if err != nil {
		t.Fatal(err)
	}
	seed, _ := hybrid.GenerateMLKEMSeed()
	blob, _ := seal.SealSeed(s, seed)
	sp, _ := keyprovider.SealedPath(f.self.ID)
	if err := seal.WriteSealed(sp, blob); err != nil {
		t.Fatal(err)
	}
	if out, err := upgrade(t, "auto", false); err != nil {
		t.Fatalf("upgrade: %v\n%s", err, out)
	}
	_, ek, _ := hybrid.NewMLKEMKeyFromSeed(seed)
	if got := vaultMachine(t, f, f.self.ID).PQ.Fingerprint; got != hybrid.Fingerprint(ek) {
		t.Fatalf("published pq %s is not the existing sealed seed's key %s", got, hybrid.Fingerprint(ek))
	}
	assertUpgraded(t, f)
}

func TestUpgradeRefusesWhenSealedSeedMissing(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	if out, err := upgrade(t, "auto", false); err != nil {
		t.Fatalf("upgrade: %v\n%s", err, out)
	}
	sp, _ := keyprovider.SealedPath(f.self.ID)
	if err := os.Remove(sp); err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, f.vaultPath)
	_, err := upgrade(t, "auto", false)
	if err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("want a refusal pointing at --force, got %v", err)
	}
	if _, err := os.Stat(sp); !os.IsNotExist(err) {
		t.Fatal("refused upgrade must not write a sealed file")
	}
	for p, b := range snapshot(t, f.vaultPath) {
		if before[p] != b {
			t.Fatalf("refused upgrade changed %s", p)
		}
	}
}

func TestUpgradeForceReplacesKey(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	if out, err := upgrade(t, "auto", false); err != nil {
		t.Fatalf("upgrade: %v\n%s", err, out)
	}
	old := vaultMachine(t, f, f.self.ID).PQ.Fingerprint
	if out, err := upgrade(t, "auto", true); err != nil {
		t.Fatalf("upgrade --force: %v\n%s", err, out)
	}
	if vaultMachine(t, f, f.self.ID).PQ.Fingerprint == old {
		t.Fatal("--force must publish a new pq key")
	}
	assertUpgraded(t, f)
}

func TestUpgradeSealerNotBuilt(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	before := snapshot(t, f.vaultPath)
	// keychain is built on macOS (and would write to the real login keychain),
	// fido2 on Windows and wherever libfido2 loads (and would prompt for the
	// real security key), so each is only expected to fail elsewhere.
	sealers := []string{"tpm", "bogus"}
	if runtime.GOOS != "darwin" {
		sealers = append(sealers, "keychain")
	}
	if keyprovider.FIDO2Available() != nil {
		sealers = append(sealers, "fido2")
	}
	for _, s := range sealers {
		if _, err := upgrade(t, s, false); err == nil {
			t.Fatalf("--sealer %s must fail in this build", s)
		}
	}
	for p, b := range snapshot(t, f.vaultPath) {
		if before[p] != b {
			t.Fatalf("failed upgrade changed %s", p)
		}
	}
	if sp, _ := keyprovider.SealedPath(f.self.ID); vault.FileExists(sp) {
		t.Fatal("failed upgrade left a sealed file")
	}
}

func TestAutoSealer(t *testing.T) {
	cases := []struct {
		src  types.KeySource
		want string
		err  bool
	}{
		{types.KeySource{}, keyprovider.SealerSoftware, false},
		{types.KeySource{Source: "software"}, keyprovider.SealerSoftware, false},
		{types.KeySource{Source: "pkcs11", Module: "embedded"}, keyprovider.SealerTPM, false},
		{types.KeySource{Source: "pkcs11", Module: `C:\Program Files\wolfPKCS11\wolfpkcs11.dll`}, keyprovider.SealerTPM, false},
		{types.KeySource{Source: "pkcs11", Module: "/usr/lib/opensc-pkcs11.so"}, keyprovider.SealerFIDO2, false},
		{types.KeySource{Source: "pkcs11", Module: "/usr/lib/softhsm/libsofthsm2.so"}, "", true},
	}
	for _, c := range cases {
		got, err := keyprovider.AutoSealer(&c.src)
		if (err != nil) != c.err || got != c.want {
			t.Fatalf("%+v: got %q, %v; want %q (err %v)", c.src, got, err, c.want, c.err)
		}
	}
}

// TestUnwrapV2ViaCLIPath drives the real pull and push commands after an
// upgrade: both must open the v2 wraps through keyprovider.LoadPQKey, and
// push must keep (not replace) the master key.
func TestUnwrapV2ViaCLIPath(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	if out, err := upgrade(t, "auto", false); err != nil {
		t.Fatalf("upgrade: %v\n%s", err, out)
	}
	out, err := captureStdout(func() error { return runPull("prod", nil, false) })
	if err != nil {
		t.Fatalf("pull: %v\n%s", err, out)
	}
	if !strings.Contains(out, "FOO='bar-prod'") {
		t.Fatalf("pull output lacks the secret:\n%s", out)
	}
	if out, err := captureStdout(func() error { return runPush("", "prod", "", []string{"NEW=1"}, false) }); err != nil {
		t.Fatalf("push: %v\n%s", err, out)
	}
	if out, err = captureStdout(func() error { return runPull("prod", nil, false) }); err != nil {
		t.Fatalf("pull after push: %v\n%s", err, out)
	}
	if !strings.Contains(out, "FOO='bar-prod'") || !strings.Contains(out, "NEW='1'") {
		t.Fatalf("push after upgrade must keep the master key; pull got:\n%s", out)
	}
	if v := wrapVersionOf(t, f.paths.GetWrappedKeyPath("prod", f.self.ID)); v != 2 {
		t.Fatalf("push rewrote own wrap as version %d", v)
	}
}

// --- org (git) vaults ---

func gitRun(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// newOrgUpgradeFixture builds an org vault ~/.nvolt/orgs/acme/vault cloned
// from a local bare repo (no network) with project "app".
func newOrgUpgradeFixture(t *testing.T) (*upgradeFixture, string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("uses a shell hook")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	gitCfg := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(gitCfg, []byte("[user]\n\tname = t\n\temail = t@example.invalid\n[commit]\n\tgpgsign = false\n[init]\n\tdefaultBranch = main\n[gc]\n\tauto = 0\n\tautoDetach = false\n[receive]\n\tautogc = false\n[maintenance]\n\tauto = false\n\tautoDetach = false\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", gitCfg)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")

	f := &upgradeFixture{self: newMachineInFixture(t)}
	t.Chdir(t.TempDir()) // no local .nvolt here
	bare := filepath.Join(t.TempDir(), "vault.git")
	gitRun(t, filepath.Dir(bare), "init", "--bare", bare)
	hp, _ := vault.GetHomePaths()
	f.vaultPath = filepath.Join(hp.Orgs, "acme", "vault")
	if err := os.MkdirAll(filepath.Dir(f.vaultPath), 0o755); err != nil {
		t.Fatal(err)
	}
	gitRun(t, filepath.Dir(f.vaultPath), "clone", bare, f.vaultPath)
	populateVault(t, f, "app")
	gitRun(t, f.vaultPath, "add", "-A")
	gitRun(t, f.vaultPath, "commit", "-m", "seed")
	gitRun(t, f.vaultPath, "push", "origin", "HEAD")
	return f, bare
}

func TestUpgradeOrgVaultPushes(t *testing.T) {
	f, bare := newOrgUpgradeFixture(t)
	if out, err := upgrade(t, "auto", false); err != nil {
		t.Fatalf("upgrade: %v\n%s", err, out)
	}
	assertUpgraded(t, f)
	if st := gitRun(t, f.vaultPath, "status", "--porcelain"); st != "" {
		t.Fatalf("vault not clean after upgrade:\n%s", st)
	}
	pushed := gitRun(t, bare, "show", "HEAD:machines/"+f.self.ID+".json")
	if !strings.Contains(pushed, `"pq"`) {
		t.Fatalf("pushed machine file lacks pq:\n%s", pushed)
	}
	if !strings.Contains(gitRun(t, bare, "show", "HEAD:app/wrapped_keys/prod/"+f.self.ID+".json"), `"version": 2`) {
		t.Fatal("pushed own wrap is not v2")
	}
}

// Review focus 2: a rejected push leaves no sealed file, no local commit and
// no pq in machine-info.json; a later run can start over cleanly.
func TestUpgradePushRejectedRollsBack(t *testing.T) {
	f, bare := newOrgUpgradeFixture(t)
	hook := filepath.Join(bare, "hooks", "pre-receive")
	if err := os.WriteFile(hook, []byte("#!/bin/sh\necho rejected >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	head := gitRun(t, f.vaultPath, "rev-parse", "HEAD")
	if _, err := upgrade(t, "auto", false); err == nil {
		t.Fatal("want an error when the push is rejected")
	}
	if got := gitRun(t, f.vaultPath, "rev-parse", "HEAD"); got != head {
		t.Fatalf("local commit not rolled back: HEAD %s, want %s", got, head)
	}
	if st := gitRun(t, f.vaultPath, "status", "--porcelain"); st != "" {
		t.Fatalf("vault work tree not restored:\n%s", st)
	}
	if vaultMachine(t, f, f.self.ID).PQ != nil {
		t.Fatal("pq block left in the vault")
	}
	// The new sealed seed is kept (a push that landed remotely despite a
	// client-side error stays recoverable); nothing references it locally.
	sp, _ := keyprovider.SealedPath(f.self.ID)
	blob, err := os.ReadFile(sp)
	if err != nil {
		t.Fatalf("sealed seed must be kept for the retry: %v", err)
	}
	if mi, _ := vault.LoadMachineInfo(); mi.PQ != nil || (mi.KeySource != nil && mi.KeySource.PQSealer != "") {
		t.Fatalf("machine-info.json changed: %+v %+v", mi.PQ, mi.KeySource)
	}

	// Push works again: the retry publishes the SAME key.
	if err := os.Remove(hook); err != nil {
		t.Fatal(err)
	}
	if out, err := upgrade(t, "auto", false); err != nil {
		t.Fatalf("retry: %v\n%s", err, out)
	}
	assertUpgraded(t, f)
	s, _ := keyprovider.SealerFor(f.self.ID, &types.KeySource{PQSealer: keyprovider.SealerSoftware})
	seed, err := seal.UnsealSeed(s, blob)
	if err != nil {
		t.Fatal(err)
	}
	_, ek, _ := hybrid.NewMLKEMKeyFromSeed(seed)
	if got := vaultMachine(t, f, f.self.ID).PQ.Fingerprint; got != hybrid.Fingerprint(ek) {
		t.Fatal("retry published a different key than the one sealed by the failed run")
	}
}

// --force with one of two vaults rejecting the push: the vault that took the
// new key and the one still on the old key must both stay openable, and a
// plain re-run finishes the switch (old seed kept as <id>.sealed.prev).
func TestUpgradeForcePartialFailureRecovers(t *testing.T) {
	org, bare := newOrgUpgradeFixture(t)
	local := &upgradeFixture{self: org.self}
	cwd, _ := os.Getwd()
	local.vaultPath = filepath.Join(cwd, ".nvolt")
	if err := vault.InitializeVaultDirectory(local.vaultPath); err != nil {
		t.Fatal(err)
	}
	populateVault(t, local, "")
	if out, err := upgrade(t, "auto", false); err != nil {
		t.Fatalf("upgrade: %v\n%s", err, out)
	}
	oldFP := vaultMachine(t, org, org.self.ID).PQ.Fingerprint

	retired := 0
	oldRetire := retireOldSealKey
	t.Cleanup(func() { retireOldSealKey = oldRetire })
	retireOldSealKey = func(*types.KeySource, string) { retired++ }

	hook := filepath.Join(bare, "hooks", "pre-receive")
	if err := os.WriteFile(hook, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := upgrade(t, "auto", true); err == nil {
		t.Fatal("want an error: org vault rejected the push")
	}
	if retired != 0 {
		t.Fatal("the old sealing key must stay while a vault still lists the old key")
	}
	if vaultMachine(t, local, org.self.ID).PQ.Fingerprint == oldFP {
		t.Fatal("local vault should hold the new key")
	}
	if vaultMachine(t, org, org.self.ID).PQ.Fingerprint != oldFP {
		t.Fatal("org vault should still hold the old key")
	}
	sp, _ := keyprovider.SealedPath(org.self.ID)
	if !vault.FileExists(sp + ".prev") {
		t.Fatal("old seed must be kept while a vault still lists the old key")
	}

	if err := os.Remove(hook); err != nil {
		t.Fatal(err)
	}
	if out, err := upgrade(t, "auto", false); err != nil {
		t.Fatalf("finishing re-run: %v\n%s", err, out)
	}
	assertUpgraded(t, org)
	assertUpgraded(t, local)
	if vault.FileExists(sp + ".prev") {
		t.Fatal(".prev must be removed once every vault has the new key")
	}
	// Review 4: the plain re-run that finishes a partial switch also retires
	// the old sealing key (<label>.old on a tpm token).
	if retired != 1 {
		t.Fatalf("old sealing key retired %d times on the finishing re-run, want 1", retired)
	}
}

// Review fix: a push must never replace the master key because this
// machine's keys failed to load (here: sealed seed missing after upgrade).
func TestPushFailsWhenSealedSeedMissing(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	if out, err := upgrade(t, "auto", false); err != nil {
		t.Fatalf("upgrade: %v\n%s", err, out)
	}
	sp, _ := keyprovider.SealedPath(f.self.ID)
	if err := os.Remove(sp); err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, f.vaultPath)
	if _, err := captureStdout(func() error { return runPush("", "prod", "", []string{"NEW=1"}, false) }); err == nil {
		t.Fatal("push must fail when the pq key cannot be loaded")
	}
	after := snapshot(t, f.vaultPath)
	if len(after) != len(before) {
		t.Fatalf("push changed the vault file set: %d -> %d", len(before), len(after))
	}
	for p, b := range before {
		if after[p] != b {
			t.Fatalf("failed push changed %s", p)
		}
	}
}

func TestPushFreshEnvCreatesKey(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	if out, err := upgrade(t, "auto", false); err != nil {
		t.Fatalf("upgrade: %v\n%s", err, out)
	}
	if out, err := captureStdout(func() error { return runPush("", "staging", "", []string{"S=1"}, false) }); err != nil {
		t.Fatalf("push to a fresh env: %v\n%s", err, out)
	}
	out, err := captureStdout(func() error { return runPull("staging", nil, false) })
	if err != nil || !strings.Contains(out, "S='1'") {
		t.Fatalf("pull staging: %v\n%s", err, out)
	}
	if v := wrapVersionOf(t, f.paths.GetWrappedKeyPath("staging", f.self.ID)); v != 2 {
		t.Fatalf("fresh env own wrap version %d, want 2", v)
	}
}

// TestUpgradeHelpPKCS11Fallback (rc2): the help must not send a PKCS#11
// (TPM/YubiKey PIV) machine to --sealer software, which needs
// ~/.nvolt/private_key.pem that such a machine does not have.
func TestUpgradeHelpPKCS11Fallback(t *testing.T) {
	long := machineUpgradeCmd.Long
	for _, want := range []string{"private_key.pem", "software-key machines", "TPM2 seal is not built",
		"stays v1", "vault policy at v1", "--sealer fido2", "another machine"} {
		if !strings.Contains(long, want) {
			t.Errorf("machine upgrade help lacks %q", want)
		}
	}
}
