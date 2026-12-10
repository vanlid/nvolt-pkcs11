package mobile

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	git "github.com/go-git/go-git/v5"
	gitconfig "github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/plumbing/transport"

	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/trust"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
	"github.com/iluxav/nvolt/pkg/types"
)

// --- software hardware stand-ins -------------------------------------------

type p256Key struct{ priv *ecdh.PrivateKey }

func (p256Key) KeyType() string { return "p256" }
func (k p256Key) PublicDER() ([]byte, error) {
	return x509.MarshalPKIXPublicKey(k.priv.PublicKey())
}
func (k p256Key) Recover(ct []byte) ([]byte, error) {
	return hybrid.NewSoftwareP256Key(k.priv).Recover(ct)
}

type rsaKey struct{ priv *rsa.PrivateKey }

func (rsaKey) KeyType() string { return "rsa" }
func (k rsaKey) PublicDER() ([]byte, error) {
	return x509.MarshalPKIXPublicKey(&k.priv.PublicKey)
}
func (k rsaKey) Recover(ct []byte) ([]byte, error) {
	return hybrid.NewSoftwareRSAKey(k.priv).Recover(ct)
}

func newP256(t *testing.T) p256Key {
	t.Helper()
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return p256Key{k}
}

// softSealer is the core software sealer under a random secret.
func softSealer(t *testing.T) Sealer {
	t.Helper()
	b := make([]byte, 32)
	rand.Read(b)
	return seal.NewSoftwareSealer(b)
}

// identity is one machine's key material on the test side.
type identity struct {
	id   string
	ck   ClassicalKey
	s    Sealer
	blob []byte
}

// --- vault fixtures ---------------------------------------------------------

// laptop makes an RSA+pq machine (as the CLI would after `machine upgrade`).
func laptop(t *testing.T) (*identity, *types.MachineInfo) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ck := rsaKey{priv}
	der, _ := ck.PublicDER()
	seed, err := hybrid.GenerateMLKEMSeed()
	if err != nil {
		t.Fatal(err)
	}
	_, ek, err := hybrid.NewMLKEMKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	s := softSealer(t)
	blob, err := seal.SealSeed(s, seed)
	if err != nil {
		t.Fatal(err)
	}
	m := &types.MachineInfo{
		ID: "laptop", Hostname: "laptop", KeyType: "rsa", CreatedAt: time.Now().UTC(),
		PublicKey:   string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
		Fingerprint: hybrid.Fingerprint(der),
		PQ: &types.PQInfo{Alg: model.AlgMLKEM, PublicKey: base64.StdEncoding.EncodeToString(ek),
			Fingerprint: hybrid.Fingerprint(ek), Sealer: s.Name()},
	}
	return &identity{id: "laptop", ck: ck, s: s, blob: blob}, m
}

// seedVault writes a vault with the laptop machine and secret API_KEY=v1 in
// env "default" into dir. projectVault picks a project vault laid out exactly
// as the CLI writes one (pqvolt init/push in dir, through the CLI's own path
// code: <dir>/.nvolt/.nvolt/, as upstream nvolt), else an org vault with
// project "demo".
func seedVault(t *testing.T, dir string, projectVault bool, m *types.MachineInfo) {
	t.Helper()
	var v vaultops.Vault
	if projectVault {
		local := filepath.Join(dir, vault.NvoltDir) // vault.GetLocalVaultPath() with cwd dir
		if err := vault.InitializeVaultDirectory(local); err != nil {
			t.Fatal(err)
		}
		v = vault.CoreVault(vault.GetVaultPaths(local, ""))
	} else {
		v = vaultops.Vault{MachinesDir: filepath.Join(dir, "machines"),
			WrappedKeysDir: filepath.Join(dir, "demo", "wrapped_keys"),
			SecretsDir:     filepath.Join(dir, "demo", "secrets"), Project: "demo"}
	}
	if err := v.AddMachine(m); err != nil {
		t.Fatal(err)
	}
	mk := make([]byte, 32)
	rand.Read(mk)
	if err := v.WrapFor(m, "default", mk, m.ID); err != nil {
		t.Fatal(err)
	}
	es, err := vault.EncryptSecret(mk, "v1")
	if err != nil {
		t.Fatal(err)
	}
	if err := vault.SaveEncryptedSecret(&vault.Paths{Secrets: v.SecretsDir}, "default", "API_KEY", es); err != nil {
		t.Fatal(err)
	}
}

// seedFlatProjectVault is seedVault's project vault moved one level up, to
// <dir>/.nvolt/{machines,secrets,wrapped_keys}: the layout the apps used
// before 25.3 (vanlid/github-runners has it, written by the CLI through its
// vault-cwd symlink .nvolt -> ../..).
func seedFlatProjectVault(t *testing.T, dir string, m *types.MachineInfo) {
	t.Helper()
	seedVault(t, dir, true, m)
	nested := filepath.Join(dir, ".nvolt", ".nvolt")
	es, err := os.ReadDir(nested)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range es {
		if err := os.Rename(filepath.Join(nested, e.Name()), filepath.Join(dir, ".nvolt", e.Name())); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Remove(nested); err != nil {
		t.Fatal(err)
	}
}

// newRemote creates a bare repo holding one commit made by fill(workdir) and
// returns its file:// URL.
func newRemote(t *testing.T, name string, fill func(dir string)) string {
	t.Helper()
	skipFileRemotesOnWindows(t)
	base := t.TempDir()
	bare := filepath.Join(base, "owner", name+".git")
	if _, err := git.PlainInit(bare, true); err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(base, "seed")
	r, err := git.PlainInit(work, false)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(work, "README.md"), []byte("vault\n"), 0o644)
	fill(work)
	wt, _ := r.Worktree()
	if err := wt.AddWithOptions(&git.AddOptions{All: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := wt.Commit("seed", &git.CommitOptions{Author: &object.Signature{Name: "t", Email: "t@t", When: time.Now()}}); err != nil {
		t.Fatal(err)
	}
	url := "file://" + bare
	if _, err := r.CreateRemote(&gitconfig.RemoteConfig{Name: "origin", URLs: []string{url}}); err != nil {
		t.Fatal(err)
	}
	if err := r.Push(&git.PushOptions{RemoteName: "origin"}); err != nil {
		t.Fatal(err)
	}
	return url
}

// fresh clones url into a new dir (an independent observer of the remote).
func fresh(t *testing.T, url string) string {
	t.Helper()
	d := t.TempDir()
	if _, err := git.PlainClone(d, false, &git.CloneOptions{URL: url}); err != nil {
		t.Fatal(err)
	}
	return d
}

func js(t *testing.T) func(string, error) []string {
	t.Helper()
	return func(s string, err error) []string {
		t.Helper()
		return decodeList(t, s, err)
	}
}

func decodeList(t *testing.T, s string, err error) []string {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	if err := json.Unmarshal([]byte(s), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// orgSetup: an org vault remote, the laptop client unlocked on demo/default,
// and a phone client that has joined and been granted.
type orgEnv struct {
	url          string
	lap, phone   *Client
	lapID, phID  string
	lapI, phoneI *identity
}

func setupOrg(t *testing.T, grantPhone bool) *orgEnv {
	t.Helper()
	li, lm := laptop(t)
	url := newRemote(t, "vault", func(d string) { seedVault(t, d, false, lm) })
	e := &orgEnv{url: url, lapI: li}
	e.lap = NewClient(t.TempDir(), "")
	var err error
	if e.lapID, err = e.lap.AddRepo(url); err != nil {
		t.Fatal(err)
	}
	if err := e.lap.Unlock(e.lapID, "demo", "default", li.id, li.ck, li.s, li.blob); err != nil {
		t.Fatal(err)
	}
	e.phone = NewClient(t.TempDir(), "")
	if e.phID, err = e.phone.AddRepo(url); err != nil {
		t.Fatal(err)
	}
	pi := &identity{id: "wvanl-pixel-abcdef12", ck: newP256(t), s: softSealer(t)}
	if pi.blob, err = e.phone.Join(e.phID, pi.id, "Pixel", pi.ck, pi.s); err != nil {
		t.Fatal(err)
	}
	e.phoneI = pi
	if grantPhone {
		if err := e.lap.Sync(e.lapID); err != nil {
			t.Fatal(err)
		}
		if err := e.lap.Grant(e.lapID, "demo", "default", pi.id); err != nil {
			t.Fatal(err)
		}
		if err := e.lap.Push(e.lapID, "grant phone"); err != nil {
			t.Fatal(err)
		}
		if err := e.phone.Sync(e.phID); err != nil {
			t.Fatal(err)
		}
		if err := e.phone.Unlock(e.phID, "demo", "default", pi.id, pi.ck, pi.s, pi.blob); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

// --- tests ------------------------------------------------------------------

func TestAddRepoDetectsKinds(t *testing.T) {
	_, lm := laptop(t)
	orgURL := newRemote(t, "org", func(d string) { seedVault(t, d, false, lm) })
	projURL := newRemote(t, "proj", func(d string) { seedVault(t, d, true, lm) })
	emptyURL := newRemote(t, "empty", func(string) {})
	c := NewClient(t.TempDir(), "")
	ids := map[string]string{}
	for name, u := range map[string]string{"org": orgURL, "project": projURL, "empty": emptyURL} {
		id, err := c.AddRepo(u)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		ids[name] = id
	}
	again, err := c.AddRepo(orgURL)
	if err != nil || again != ids["org"] {
		t.Fatalf("re-adding the same URL: %q %v", again, err)
	}
	s, err := c.ListRepos()
	if err != nil {
		t.Fatal(err)
	}
	var rs []struct{ ID, URL, Kind string }
	if err := json.Unmarshal([]byte(s), &rs); err != nil {
		t.Fatal(err)
	}
	kinds := map[string]string{}
	for _, r := range rs {
		kinds[r.ID] = r.Kind
	}
	if kinds[ids["org"]] != "org" || kinds[ids["project"]] != "project" || kinds[ids["empty"]] != "org" {
		t.Fatalf("kinds %v ids %v", kinds, ids)
	}
	if p := js(t)(c.ListProjects(ids["org"])); len(p) != 1 || p[0] != "demo" {
		t.Fatalf("org projects %v", p)
	}
	if p := js(t)(c.ListProjects(ids["project"])); len(p) != 1 || p[0] != "" {
		t.Fatalf("project-vault projects %v", p)
	}
	if e := js(t)(c.ListEnvs(ids["project"], "")); len(e) != 1 || e[0] != "default" {
		t.Fatalf("envs %v", e)
	}
	if k := js(t)(c.ListKeys(ids["org"], "demo", "default")); len(k) != 1 || k[0] != "API_KEY" {
		t.Fatalf("keys %v", k)
	}
	if _, err := c.ListEnvs(ids["project"], "demo"); err == nil {
		t.Fatal("project vault accepted a project name")
	}
	if _, err := c.ListKeys(ids["org"], "../x", "default"); err == nil {
		t.Fatal("path traversal in project accepted")
	}
}

func TestRepoIDFromURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://github.com/vanlid/nvolt-test-vault.git": "vanlid_nvolt-test-vault",
		"https://github.com/vanlid/nvolt-test-vault":     "vanlid_nvolt-test-vault",
		"file:///tmp/x/owner/vault.git":                  "owner_vault",
	} {
		if got, err := repoIDFromURL(in); err != nil || got != want {
			t.Errorf("%s: %q %v", in, got, err)
		}
	}
}

func TestJoinUnlockRevealPutPush(t *testing.T) {
	e := setupOrg(t, false)
	pi := e.phoneI

	// join published machine JSON (p256 + pq) and the fail-closed marker
	obs := fresh(t, e.url)
	b, err := os.ReadFile(filepath.Join(obs, "machines", pi.id+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var m types.MachineInfo
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if m.KeyType != "p256" || m.PQ == nil || m.PQ.Sealer != "software" || m.Hostname != "Pixel" {
		t.Fatalf("machine json %s", b)
	}
	if _, err := os.Stat(filepath.Join(obs, "machines", model.MarkerFileName)); err != nil {
		t.Fatal("marker not pushed")
	}
	// the returned blob is the framed NVPQ1 blob, not the raw payload
	if name, _, err := seal.DecodeBlob(pi.blob); err != nil || name != "software" {
		t.Fatalf("blob: %q %v", name, err)
	}
	// another key under the same id is refused
	if _, err := e.phone.Join(e.phID, pi.id, "Pixel", newP256(t), pi.s); err == nil {
		t.Fatal("join with another key under an existing id succeeded")
	}
	// half-join recovery: same key, blob lost, no grant yet -> fresh pq block
	lost := pi.blob
	if pi.blob, err = e.phone.Join(e.phID, pi.id, "Pixel", pi.ck, pi.s); err != nil {
		t.Fatalf("rejoin: %v", err)
	}
	var m2 types.MachineInfo
	b2, _ := os.ReadFile(filepath.Join(fresh(t, e.url), "machines", pi.id+".json"))
	json.Unmarshal(b2, &m2)
	if m2.PQ == nil || m2.PQ.PublicKey == m.PQ.PublicKey {
		t.Fatal("rejoin did not publish a new pq key")
	}
	ms := e.phone
	var list []machineJSON
	s, _ := ms.ListMachines(e.phID)
	json.Unmarshal([]byte(s), &list)
	if len(list) != 2 || list[1].ID != pi.id || list[1].KeyType != "p256" || !list[1].HasPQ {
		t.Fatalf("machines %s", s)
	}

	// not granted yet
	if err := e.phone.Unlock(e.phID, "demo", "default", pi.id, pi.ck, pi.s, pi.blob); err == nil ||
		!strings.Contains(err.Error(), "grant") {
		t.Fatalf("unlock before grant: %v", err)
	}
	if _, err := e.phone.Reveal(e.phID, "demo", "default", "API_KEY"); err == nil {
		t.Fatal("reveal while locked")
	}

	// laptop grants, phone syncs and unlocks
	if err := e.lap.Sync(e.lapID); err != nil {
		t.Fatal(err)
	}
	if err := e.lap.Grant(e.lapID, "demo", "default", pi.id); err != nil {
		t.Fatal(err)
	}
	if err := e.lap.Push(e.lapID, "grant phone"); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatal(err)
	}
	// wrong sealer cannot open the blob
	if err := e.phone.Unlock(e.phID, "demo", "default", pi.id, pi.ck, softSealer(t), pi.blob); err == nil {
		t.Fatal("unlock with another sealer key")
	}
	if err := e.phone.Unlock(e.phID, "demo", "default", pi.id, pi.ck, pi.s, pi.blob); err != nil {
		t.Fatal(err)
	}
	if v, err := e.phone.Reveal(e.phID, "demo", "default", "API_KEY"); err != nil || v != "v1" {
		t.Fatalf("reveal %q %v", v, err)
	}
	// the blob from before the rejoin no longer opens the wrap
	if err := e.phone.Unlock(e.phID, "demo", "default", pi.id, pi.ck, pi.s, lost); err == nil {
		t.Fatal("stale blob unlocked")
	}
	// once granted, a rejoin is refused (it would orphan the grant)
	if _, err := e.phone.Join(e.phID, pi.id, "Pixel", pi.ck, pi.s); err == nil || !strings.Contains(err.Error(), "granted") {
		t.Fatalf("rejoin after grant: %v", err)
	}

	// put + delete + push; the laptop sees it
	if err := e.phone.Put(e.phID, "demo", "default", "NEW_KEY", "from phone"); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Push(e.phID, "phone edit"); err != nil {
		t.Fatal(err)
	}
	if err := e.lap.Sync(e.lapID); err != nil {
		t.Fatal(err)
	}
	if v, err := e.lap.Reveal(e.lapID, "demo", "default", "NEW_KEY"); err != nil || v != "from phone" {
		t.Fatalf("laptop reveal %q %v", v, err)
	}
	if err := e.phone.Delete(e.phID, "demo", "default", "NEW_KEY"); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Push(e.phID, "phone delete"); err != nil {
		t.Fatal(err)
	}
	if k := js(t)(e.lap.ListKeys(e.lapID, "demo", "default")); len(k) != 2 {
		t.Fatalf("laptop before sync %v", k)
	}
	if err := e.lap.Sync(e.lapID); err != nil {
		t.Fatal(err)
	}
	if k := js(t)(e.lap.ListKeys(e.lapID, "demo", "default")); len(k) != 1 || k[0] != "API_KEY" {
		t.Fatalf("laptop after sync %v", k)
	}
}

func TestJoinProjectVault(t *testing.T) {
	_, lm := laptop(t)
	url := newRemote(t, "vault", func(d string) { seedVault(t, d, true, lm) })
	c := NewClient(t.TempDir(), "")
	id, err := c.AddRepo(url)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Join(id, "phone", "Pixel", newP256(t), softSealer(t)); err != nil {
		t.Fatal(err)
	}
	obs := fresh(t, url)
	for _, f := range []string{"phone.json", model.MarkerFileName} {
		if _, err := os.Stat(filepath.Join(obs, ".nvolt", ".nvolt", "machines", f)); err != nil {
			t.Fatalf("%s not pushed: %v", f, err)
		}
	}
}

func TestSyncConflict(t *testing.T) {
	e := setupOrg(t, true)

	// non-overlapping edits: phone's local edit survives a fast-forward
	if err := e.phone.Put(e.phID, "demo", "default", "PHONE_ONLY", "p"); err != nil {
		t.Fatal(err)
	}
	if err := e.lap.Put(e.lapID, "demo", "default", "LAPTOP_ONLY", "l"); err != nil {
		t.Fatal(err)
	}
	if err := e.lap.Push(e.lapID, "laptop"); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatal(err)
	}
	if k := js(t)(e.phone.ListKeys(e.phID, "demo", "default")); strings.Join(k, ",") != "API_KEY,LAPTOP_ONLY,PHONE_ONLY" {
		t.Fatalf("after ff %v", k)
	}
	if err := e.phone.Push(e.phID, "phone"); err != nil {
		t.Fatal(err)
	}

	// same file on both sides: conflict, local edit kept, remote untouched
	if err := e.lap.Sync(e.lapID); err != nil {
		t.Fatal(err)
	}
	if err := e.lap.Put(e.lapID, "demo", "default", "API_KEY", "laptop-v2"); err != nil {
		t.Fatal(err)
	}
	if err := e.lap.Push(e.lapID, "laptop v2"); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Put(e.phID, "demo", "default", "API_KEY", "phone-v2"); err != nil {
		t.Fatal(err)
	}
	err := e.phone.Sync(e.phID)
	if !errors.Is(err, errSyncConflict) || !strings.HasPrefix(err.Error(), "sync conflict") {
		t.Fatalf("sync: %v", err)
	}
	if err := e.phone.Push(e.phID, "phone v2"); !errors.Is(err, errSyncConflict) {
		t.Fatalf("push over a conflict: %v", err)
	}
	if v, _ := e.phone.Reveal(e.phID, "demo", "default", "API_KEY"); v != "phone-v2" {
		t.Fatalf("local edit lost: %q", v)
	}
	if err := e.lap.Sync(e.lapID); err != nil {
		t.Fatal(err)
	}
	if v, _ := e.lap.Reveal(e.lapID, "demo", "default", "API_KEY"); v != "laptop-v2" {
		t.Fatalf("remote changed: %q", v)
	}
}

func TestPushRejectedKeepsChanges(t *testing.T) {
	e := setupOrg(t, true)
	// the remote moves after the phone's sync inside Push cannot be simulated
	// without hooks; instead check a push to a vanished remote undoes the commit
	if err := e.phone.Put(e.phID, "demo", "default", "X", "1"); err != nil {
		t.Fatal(err)
	}
	r, _ := git.PlainOpen(e.phone.repoDir(e.phID))
	before, _ := r.Head()
	bare := strings.TrimPrefix(e.url, "file://")
	if err := os.Rename(bare, bare+".gone"); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Push(e.phID, "x"); err == nil {
		t.Fatal("push to a missing remote succeeded")
	}
	os.Rename(bare+".gone", bare)
	after, _ := r.Head()
	if before.Hash() != after.Hash() {
		t.Fatal("HEAD moved after a failed push")
	}
	if err := e.phone.Push(e.phID, "x"); err != nil {
		t.Fatal(err)
	}
	if err := e.lap.Sync(e.lapID); err != nil {
		t.Fatal(err)
	}
	if v, err := e.lap.Reveal(e.lapID, "demo", "default", "X"); err != nil || v != "1" {
		t.Fatalf("%q %v", v, err)
	}
}

func TestGrantWritesV2(t *testing.T) {
	e := setupOrg(t, true)
	obs := fresh(t, e.url)
	b, err := os.ReadFile(filepath.Join(obs, "demo", "wrapped_keys", "default", e.phoneI.id+".json"))
	if err != nil {
		t.Fatal(err)
	}
	v1, v2, err := model.ParseWrapped(b)
	if err != nil || v1 != nil || v2 == nil || v2.Version != 2 || v2.Classical.Alg != "p256-ecdh" || v2.GrantedBy != "laptop" {
		t.Fatalf("wrap: %s %v", b, err)
	}
	// grant needs an unlocked env
	c := NewClient(t.TempDir(), "")
	id, _ := c.AddRepo(e.url)
	if err := c.Grant(id, "demo", "default", "laptop"); !errors.Is(err, errLocked) {
		t.Fatalf("grant while locked: %v", err)
	}
	// the phone can grant too (p256 machine wrapping for an rsa+pq machine)
	if err := e.phone.Grant(e.phID, "demo", "default", "laptop"); err != nil {
		t.Fatal(err) // already granted: no-op
	}
}

func TestLockZeroes(t *testing.T) {
	e := setupOrg(t, true)
	e.phone.keysMu.Lock()
	u, ok := e.phone.keys[unlockKey(e.phID, "demo", "default")]
	e.phone.keysMu.Unlock()
	if !ok {
		t.Fatal("not unlocked")
	}
	mk := u.masterKey
	e.phone.Lock()
	for _, b := range mk {
		if b != 0 {
			t.Fatal("master key not zeroed")
		}
	}
	if _, err := e.phone.Reveal(e.phID, "demo", "default", "API_KEY"); !errors.Is(err, errLocked) {
		t.Fatalf("reveal after lock: %v", err)
	}
	if err := e.phone.Put(e.phID, "demo", "default", "K", "v"); !errors.Is(err, errLocked) {
		t.Fatalf("put after lock: %v", err)
	}
}

func TestRunVectors(t *testing.T) {
	c := NewClient(t.TempDir(), "")
	dir := filepath.Join("..", "..", "testdata", "vectors")
	if got, err := c.RunVectors(dir); err != nil || got != "ok 13" {
		t.Fatalf("dir: %q %v", got, err)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	var arr []json.RawMessage
	for _, f := range files {
		b, _ := os.ReadFile(f)
		arr = append(arr, b)
	}
	all, _ := json.Marshal(arr)
	if got, err := c.RunVectors(string(all)); err != nil || got != "ok 13" {
		t.Fatalf("json: %q %v", got, err)
	}
	// a tampered vector fails
	var v map[string]any
	json.Unmarshal(arr[0], &v)
	v["expected_master_key"] = base64.StdEncoding.EncodeToString(make([]byte, 32))
	bad, _ := json.Marshal(v)
	if _, err := c.RunVectors(string(bad)); err == nil {
		t.Fatal("tampered vector passed")
	}
}

func TestGitErrMessages(t *testing.T) {
	if err := gitErr(transport.ErrAuthorizationFailed, true, "GitHub token"); !strings.Contains(err.Error(), "contents: write") {
		t.Fatal(err)
	}
	if err := gitErr(errors.New("unexpected client error: 403 Forbidden"), true, "GitHub token"); !strings.Contains(err.Error(), "contents: write") {
		t.Fatal(err)
	}
	if err := gitErr(git.ErrNonFastForwardUpdate, true, "GitHub token"); !errors.Is(err, errSyncConflict) {
		t.Fatal(err)
	}
}

func TestAuthOnlyForHTTPS(t *testing.T) {
	c := NewClient(t.TempDir(), "tok")
	for _, u := range []string{"file:///x", "http://github.com/a/b", "https://evil.example/a/b", "https://github.com.evil.example/a/b"} {
		if c.auth(u) != nil {
			t.Fatalf("token sent to %s", u)
		}
	}
	if _, err := c.AddRepo("http://github.com/a/b"); err == nil {
		t.Fatal("http:// accepted")
	}
	if c.auth("https://github.com/a/b") == nil {
		t.Fatal("no auth for https")
	}
}

// sealerHook runs fn inside Unseal (stands in for a biometric prompt).
type sealerHook struct {
	Sealer
	fn func()
}

func (s sealerHook) Unseal(p []byte) ([]byte, error) { s.fn(); return s.Sealer.Unseal(p) }

func TestLockDuringUnlockStoresNothing(t *testing.T) {
	e := setupOrg(t, true)
	pi := e.phoneI
	e.phone.Lock()
	done := make(chan struct{})
	hook := sealerHook{pi.s, func() {
		go func() { e.phone.Lock(); close(done) }() // must not wait for Unlock
		<-done
	}}
	if err := e.phone.Unlock(e.phID, "demo", "default", pi.id, pi.ck, hook, pi.blob); err == nil {
		t.Fatal("unlock succeeded although Lock ran meanwhile")
	}
	if _, err := e.phone.Reveal(e.phID, "demo", "default", "API_KEY"); !errors.Is(err, errLocked) {
		t.Fatalf("key stored after Lock: %v", err)
	}
}

func TestSyncInterruptedIsRecoverable(t *testing.T) {
	e := setupOrg(t, true)
	if err := e.lap.Put(e.lapID, "demo", "default", "API_KEY", "v2"); err != nil {
		t.Fatal(err)
	}
	if err := e.lap.Push(e.lapID, "v2"); err != nil {
		t.Fatal(err)
	}
	// a sync killed after writing the remote's files but before moving HEAD
	rel := filepath.Join("demo", "secrets", "default", "API_KEY.enc.json")
	b, _ := os.ReadFile(filepath.Join(fresh(t, e.url), rel))
	if err := os.WriteFile(filepath.Join(e.phone.repoDir(e.phID), rel), b, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatalf("sync after interruption: %v", err)
	}
	if v, err := e.phone.Reveal(e.phID, "demo", "default", "API_KEY"); err != nil || v != "v2" {
		t.Fatalf("%q %v", v, err)
	}
	r, _ := git.PlainOpen(e.phone.repoDir(e.phID))
	wt, _ := r.Worktree()
	if st, _ := wt.Status(); !st.IsClean() {
		t.Fatalf("worktree not clean: %v", st)
	}
}

// rotate re-keys demo/default in the laptop's clone the way `nvolt rotate`
// does: new master key, rewrap every machine, re-encrypt secrets.
func rotate(t *testing.T, e *orgEnv) {
	t.Helper()
	dir := e.lap.repoDir(e.lapID)
	v := vaultops.Vault{MachinesDir: filepath.Join(dir, "machines"),
		WrappedKeysDir: filepath.Join(dir, "demo", "wrapped_keys"),
		SecretsDir:     filepath.Join(dir, "demo", "secrets"), Project: "demo"}
	mk := make([]byte, 32)
	rand.Read(mk)
	ms, _ := v.ListMachines()
	if err := v.WrapAll(ms, "default", mk, "laptop"); err != nil {
		t.Fatal(err)
	}
	es, _ := vault.EncryptSecret(mk, "rotated")
	if err := vault.SaveEncryptedSecret(&vault.Paths{Secrets: v.SecretsDir}, "default", "API_KEY", es); err != nil {
		t.Fatal(err)
	}
	if err := e.lap.Push(e.lapID, "rotate"); err != nil {
		t.Fatal(err)
	}
}

func TestRemoteRotationDropsKey(t *testing.T) {
	e := setupOrg(t, true)
	pi := e.phoneI
	// local edit made with the old key + remote rotation = conflict
	if err := e.phone.Put(e.phID, "demo", "default", "NEW_KEY", "old-key"); err != nil {
		t.Fatal(err)
	}
	rotate(t, e)
	if err := e.phone.Sync(e.phID); !errors.Is(err, errSyncConflict) || !strings.Contains(err.Error(), "master key") {
		t.Fatalf("sync after rotation: %v", err)
	}
	if _, err := e.phone.Reveal(e.phID, "demo", "default", "API_KEY"); !errors.Is(err, errLocked) {
		t.Fatalf("stale key kept: %v", err)
	}
	// "keep remote" through the public API, then a fresh unlock sees the new key
	if err := e.phone.DiscardLocal(e.phID); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Unlock(e.phID, "demo", "default", pi.id, pi.ck, pi.s, pi.blob); err != nil {
		t.Fatal(err)
	}
	if v, err := e.phone.Reveal(e.phID, "demo", "default", "API_KEY"); err != nil || v != "rotated" {
		t.Fatalf("%q %v", v, err)
	}
}

func TestPushRejectedAfterCommitUndoes(t *testing.T) {
	e := setupOrg(t, true)
	bare := strings.TrimPrefix(e.url, "file://")
	if err := e.phone.Put(e.phID, "demo", "default", "Y", "2"); err != nil {
		t.Fatal(err)
	}
	r, _ := git.PlainOpen(e.phone.repoDir(e.phID))
	before, _ := r.Head()
	ro := func(mode os.FileMode) {
		filepath.WalkDir(filepath.Join(bare, "objects"), func(p string, d os.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				os.Chmod(p, mode)
			}
			return nil
		})
	}
	ro(0o555)
	err := e.phone.Push(e.phID, "y")
	ro(0o755)
	if err == nil {
		t.Fatal("push into a read-only remote succeeded")
	}
	after, _ := r.Head()
	if before.Hash() != after.Hash() {
		t.Fatal("local commit not undone")
	}
	if k := js(t)(e.phone.ListKeys(e.phID, "demo", "default")); strings.Join(k, ",") != "API_KEY,Y" {
		t.Fatalf("edit lost: %v", k)
	}
	if err := e.phone.Push(e.phID, "y"); err != nil {
		t.Fatal(err)
	}
	if err := e.lap.Sync(e.lapID); err != nil {
		t.Fatal(err)
	}
	if v, err := e.lap.Reveal(e.lapID, "demo", "default", "Y"); err != nil || v != "2" {
		t.Fatalf("%q %v", v, err)
	}
}

func TestDiscardLocalResolvesEditConflict(t *testing.T) {
	e := setupOrg(t, true)
	if err := e.lap.Put(e.lapID, "demo", "default", "API_KEY", "laptop"); err != nil {
		t.Fatal(err)
	}
	if err := e.lap.Push(e.lapID, "l"); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Put(e.phID, "demo", "default", "API_KEY", "phone"); err != nil {
		t.Fatal(err)
	}
	// a stray temp file from a killed atomic write is never committed
	stray := filepath.Join(e.phone.repoDir(e.phID), "demo", "secrets", "default", "Z.enc.json.tmp")
	os.WriteFile(stray, []byte("x"), 0o644)
	if err := e.phone.Sync(e.phID); !errors.Is(err, errSyncConflict) {
		t.Fatalf("want conflict: %v", err)
	}
	if err := e.phone.DiscardLocal(e.phID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stray); err == nil {
		t.Fatal("untracked file survived DiscardLocal")
	}
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.phone.Reveal(e.phID, "demo", "default", "API_KEY"); !errors.Is(err, errLocked) {
		t.Fatalf("keys kept after discard: %v", err)
	}
	pi := e.phoneI
	if err := e.phone.Unlock(e.phID, "demo", "default", pi.id, pi.ck, pi.s, pi.blob); err != nil {
		t.Fatal(err)
	}
	if v, _ := e.phone.Reveal(e.phID, "demo", "default", "API_KEY"); v != "laptop" {
		t.Fatalf("got %q", v)
	}
	// stray .tmp files are skipped by Push
	os.WriteFile(stray, []byte("x"), 0o644)
	if err := e.phone.Put(e.phID, "demo", "default", "W", "w"); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Push(e.phID, "w"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(fresh(t, e.url), "demo", "secrets", "default", "Z.enc.json.tmp")); err == nil {
		t.Fatal("temp file pushed")
	}
}

// --- signed vault fixtures (25.4) -------------------------------------------

// signedLaptop is laptop(t) with a signing block (as `pqvolt init` makes it).
func signedLaptop(t *testing.T) (*identity, *types.MachineInfo, *sign.PrivateKey) {
	t.Helper()
	li, lm := laptop(t)
	seed, err := sign.GenerateSeed()
	if err != nil {
		t.Fatal(err)
	}
	if lm.Signing, err = members.NewSigningInfo(lm, seed); err != nil {
		t.Fatal(err)
	}
	key, err := sign.NewKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	return li, lm, key
}

// Signed fixture layouts: an org vault (project "demo"), a project vault as
// the CLI writes it (.nvolt/.nvolt/) and the flat project vault (.nvolt/).
const (
	layoutOrg    = "org"
	layoutNested = "nested"
	layoutFlat   = "flat"
)

func signedCoreVault(dir, layout string) (vaultops.Vault, string) {
	root := filepath.Join(dir, ".nvolt")
	switch layout {
	case layoutOrg:
		return vaultops.Vault{MachinesDir: filepath.Join(dir, "machines"),
			WrappedKeysDir: filepath.Join(dir, "demo", "wrapped_keys"),
			SecretsDir:     filepath.Join(dir, "demo", "secrets"), Project: "demo"}, members.LayoutOrg
	case layoutNested:
		root = filepath.Join(root, ".nvolt")
	}
	return vaultops.Vault{MachinesDir: filepath.Join(root, "machines"),
		WrappedKeysDir: filepath.Join(root, "wrapped_keys"),
		SecretsDir:     filepath.Join(root, "secrets")}, members.LayoutProject
}

// seedSignedVault creates a signed vault in dir as the laptop m (S2
// InitSigned), with environment "default" (laptop's wrap) holding
// API_KEY=v1. It returns the vault ID and the master key.
func seedSignedVault(t *testing.T, dir, layout string, m *types.MachineInfo, key *sign.PrivateKey) (string, []byte) {
	t.Helper()
	v, ml := signedCoreVault(dir, layout)
	if err := os.MkdirAll(v.MachinesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	by := vaultops.Signer{MachineID: m.ID, Key: key}
	id, ch, err := vaultops.InitSigned(v, ml, m, by)
	if err != nil {
		t.Fatal(err)
	}
	if err := vaultops.Apply(ch); err != nil {
		t.Fatal(err)
	}
	tr := trust.New("seed")
	if err := tr.Pin(id); err != nil {
		t.Fatal(err)
	}
	open := func() *vaultops.Signed {
		sv, err := vaultops.OpenSigned(v, tr)
		if err != nil {
			t.Fatal(err)
		}
		return sv
	}
	mk := make([]byte, 32)
	rand.Read(mk)
	ws, err := open().CreateEnv("default", mk, by, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := vaultops.Apply(vaultops.Changes{Writes: ws}); err != nil {
		t.Fatal(err)
	}
	w, err := open().PutSecret("default", "API_KEY", "v1", mk, by)
	if err != nil {
		t.Fatal(err)
	}
	if err := vaultops.Apply(vaultops.Changes{Writes: []vaultops.SignedWrite{w}}); err != nil {
		t.Fatal(err)
	}
	return id, mk
}

// signedEnv: a signed vault remote created by the laptop; the laptop client
// and a phone client have added it with the QR vault ID (pinned).
type signedEnv struct {
	url, vaultID string
	layout       string
	project      string // "demo" (org) or "" (project vault)
	lap, phone   *Client
	lapID, phID  string
	lapI         *identity
	lapM         *types.MachineInfo
	lapKey       *sign.PrivateKey
	mk           []byte
}

func setupSigned(t *testing.T, layout string) *signedEnv {
	t.Helper()
	li, lm, key := signedLaptop(t)
	e := &signedEnv{layout: layout, lapI: li, lapM: lm, lapKey: key}
	if layout == layoutOrg {
		e.project = "demo"
	}
	e.url = newRemote(t, "svault", func(d string) { e.vaultID, e.mk = seedSignedVault(t, d, layout, lm, key) })
	var err error
	e.lap = NewClient(t.TempDir(), "")
	if e.lapID, err = e.lap.AddRepoWithVault(e.url, e.vaultID); err != nil {
		t.Fatal(err)
	}
	e.phone = NewClient(t.TempDir(), "")
	if e.phID, err = e.phone.AddRepoWithVault(e.url, e.vaultID); err != nil {
		t.Fatal(err)
	}
	return e
}

func setupSignedOrg(t *testing.T) *signedEnv { return setupSigned(t, layoutOrg) }

func setupSignedProject(t *testing.T, nested bool) *signedEnv {
	if nested {
		return setupSigned(t, layoutNested)
	}
	return setupSigned(t, layoutFlat)
}

// remoteCommit clones the remote, runs fn on the clone, commits everything
// and pushes (the laptop's side of a change).
func remoteCommit(t *testing.T, url, msg string, fn func(dir string)) {
	t.Helper()
	d := fresh(t, url)
	fn(d)
	r, err := git.PlainOpen(d)
	if err != nil {
		t.Fatal(err)
	}
	wt, _ := r.Worktree()
	if st, err := wt.Status(); err == nil && st.IsClean() {
		return // nothing to commit
	}
	if err := wt.AddWithOptions(&git.AddOptions{All: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := wt.Commit(msg, &git.CommitOptions{All: true, Author: &object.Signature{Name: "t", Email: "t@t", When: time.Now()}}); err != nil {
		t.Fatal(err)
	}
	if err := r.Push(&git.PushOptions{RemoteName: "origin"}); err != nil {
		t.Fatal(err)
	}
}
