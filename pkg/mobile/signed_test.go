package mobile

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	git "github.com/go-git/go-git/v5"

	"github.com/iluxav/nvolt/pkg/core/link"
	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
	"github.com/iluxav/nvolt/pkg/types"
)

type vaultStatus struct {
	Signed   bool   `json:"signed"`
	VaultID  string `json:"vault_id"`
	Short    string `json:"short"`
	Pinned   bool   `json:"pinned"`
	Switched bool   `json:"switched"`
	Members  []struct {
		ID        string `json:"id"`
		Status    string `json:"status"`
		SigningFP string `json:"signing_fp"`
	} `json:"members"`
}

func getVaultStatus(t *testing.T, c *Client, id string) vaultStatus {
	t.Helper()
	s, err := c.VaultStatus(id)
	if err != nil {
		t.Fatal(err)
	}
	var vs vaultStatus
	if err := json.Unmarshal([]byte(s), &vs); err != nil {
		t.Fatal(err)
	}
	return vs
}

func (vs vaultStatus) status(id string) string {
	for _, m := range vs.Members {
		if m.ID == id {
			return m.Status
		}
	}
	return ""
}

func (vs vaultStatus) fp(id string) string {
	for _, m := range vs.Members {
		if m.ID == id {
			return m.SigningFP
		}
	}
	return ""
}

// otherVaultID is a valid vault ID of no vault here.
func otherVaultID(t *testing.T) string {
	t.Helper()
	seed, _ := sign.GenerateSeed()
	k, err := sign.NewKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	return sign.VaultID(k.Public())
}

func checkConfirmFirst(t *testing.T, err error) {
	t.Helper()
	if err == nil || err.Error() != errConfirmFirstText || !errors.Is(err, vaultops.ErrNotPinned) {
		t.Fatalf("want %q (ErrNotPinned), got %v", errConfirmFirstText, err)
	}
}

func TestAddRepoWithVaultPins(t *testing.T) {
	e := setupSignedOrg(t)
	vs := getVaultStatus(t, e.phone, e.phID)
	if !vs.Signed || !vs.Pinned || vs.Switched || vs.VaultID != e.vaultID || vs.Short != sign.ShortVaultID(e.vaultID) {
		t.Fatalf("status %+v", vs)
	}
	if es, _ := os.ReadDir(filepath.Join(e.phone.dataDir, "trust")); len(es) != 1 {
		t.Fatalf("trust dir %v", es)
	}
	if k := js(t)(e.phone.ListKeys(e.phID, "demo", "default")); len(k) != 1 || k[0] != "API_KEY" {
		t.Fatalf("keys %v", k)
	}
	// the same URL again: same ID, still pinned
	if id, err := e.phone.AddRepoWithVault(e.url, e.vaultID); err != nil || id != e.phID {
		t.Fatalf("again: %q %v", id, err)
	}
	// ListRepos output keeps its three fields
	s, _ := e.phone.ListRepos()
	if strings.Contains(s, "vault_id") || strings.Contains(s, "signed_at_add") {
		t.Fatalf("ListRepos %s", s)
	}
}

func TestAddRepoWithVaultMismatch(t *testing.T) {
	_, lm, key := signedLaptop(t)
	url := newRemote(t, "svault", func(d string) { seedSignedVault(t, d, layoutOrg, lm, key) })
	c := NewClient(t.TempDir(), "")
	other := otherVaultID(t)
	_, err := c.AddRepoWithVault(url, other)
	if err == nil || !errors.Is(err, vaultops.ErrVaultIDMismatch) ||
		!strings.HasPrefix(err.Error(), "signed vault: the QR code's vault ID ("+sign.ShortVaultID(other)+") does not match this repository's vault (") ||
		!strings.HasSuffix(err.Error(), "): not added") {
		t.Fatalf("mismatch: %v", err)
	}
	if es, _ := os.ReadDir(c.reposDir()); len(es) != 0 {
		t.Fatalf("clone left behind: %v", es)
	}
	if s, _ := c.ListRepos(); s != "[]" {
		t.Fatalf("repos %s", s)
	}
	if _, err := c.AddRepoWithVault(url, "pqv1-nonsense"); err == nil {
		t.Fatal("invalid vault ID accepted")
	}
}

func TestAddRepoWithVaultUnsignedRepo(t *testing.T) {
	_, lm := laptop(t)
	url := newRemote(t, "vault", func(d string) { seedVault(t, d, false, lm) })
	c := NewClient(t.TempDir(), "")
	if _, err := c.AddRepoWithVault(url, otherVaultID(t)); err == nil || err.Error() != errQRUnsignedText {
		t.Fatalf("unsigned: %v", err)
	}
	if s, _ := c.ListRepos(); s != "[]" {
		t.Fatalf("repos %s", s)
	}
	// AddRepoWithVault with "" is AddRepo
	if _, err := c.AddRepoWithVault(url, ""); err != nil {
		t.Fatal(err)
	}
}

func TestAddRepoDoesNotPin(t *testing.T) {
	e := setupSignedOrg(t)
	c := NewClient(t.TempDir(), "")
	id, err := c.AddRepo(e.url)
	if err != nil {
		t.Fatal(err)
	}
	vs := getVaultStatus(t, c, id)
	if !vs.Signed || vs.Pinned || vs.Switched || vs.VaultID != e.vaultID {
		t.Fatalf("status %+v", vs)
	}
	if vs.status(e.lapM.ID) != statusMember || vs.fp(e.lapM.ID) != e.lapKey.Public().Fingerprint() {
		t.Fatalf("members %+v", vs.Members)
	}
	_, err = c.ListKeys(id, "demo", "default")
	checkConfirmFirst(t, err)
	var np *vaultops.NotPinnedError
	if !errors.As(err, &np) || np.VaultID != e.vaultID {
		t.Fatalf("not pinned error carries %v", np)
	}
	for _, f := range []func() error{
		func() error { _, err := c.ListEnvs(id, "demo"); return err },
		func() error { _, err := c.ListProjects(id); return err },
		func() error { return c.Delete(id, "demo", "default", "API_KEY") },
	} {
		checkConfirmFirst(t, f())
	}
	// VaultStatus never pins
	if vs := getVaultStatus(t, c, id); vs.Pinned {
		t.Fatal("VaultStatus pinned")
	}
	if err := c.TrustVault(id, e.vaultID, ""); err != nil {
		t.Fatal(err)
	}
	if k := js(t)(c.ListKeys(id, "demo", "default")); len(k) != 1 {
		t.Fatalf("keys after trust %v", k)
	}
	if vs := getVaultStatus(t, c, id); !vs.Pinned {
		t.Fatal("not pinned after TrustVault")
	}
}

func TestVaultStatusMembers(t *testing.T) {
	e := setupSignedOrg(t)
	_, om := laptop(t)
	om.ID, om.Hostname = "other", "other"
	seed, _ := sign.GenerateSeed()
	var err error
	if om.Signing, err = members.NewSigningInfo(om, seed); err != nil {
		t.Fatal(err)
	}
	ok, _ := sign.NewKeyFromSeed(seed)
	remoteCommit(t, e.url, "add machines", func(d string) {
		raw, _ := members.MarshalMachine(om)
		data, err := members.SignMachineFile(raw, om.ID, ok, e.vaultID)
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(d, "machines", "other.json"), data, 0o644)
		os.WriteFile(filepath.Join(d, "machines", "forged.json"), []byte(`{"id":"forged","hostname":"x"}`), 0o644)
	})
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatal(err)
	}
	vs := getVaultStatus(t, e.phone, e.phID)
	want := map[string]string{e.lapM.ID: statusMember, "other": statusNotMember, "forged": statusUnverified}
	if len(vs.Members) != len(want) {
		t.Fatalf("members %+v", vs.Members)
	}
	for id, st := range want {
		if vs.status(id) != st {
			t.Fatalf("%s: %q (%+v)", id, vs.status(id), vs.Members)
		}
	}
	if vs.fp("other") != ok.Public().Fingerprint() || vs.fp("forged") != "" {
		t.Fatalf("fingerprints %+v", vs.Members)
	}
}

func TestTrustVaultWrongID(t *testing.T) {
	e := setupSignedOrg(t)
	c := NewClient(t.TempDir(), "")
	id, err := c.AddRepo(e.url)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.TrustVault(id, otherVaultID(t), ""); !errors.Is(err, vaultops.ErrVaultIDMismatch) {
		t.Fatalf("wrong ID: %v", err)
	}
	if err := c.TrustVault(id, "pqv1-x", ""); err == nil {
		t.Fatal("invalid ID accepted")
	}
	if vs := getVaultStatus(t, c, id); vs.Pinned {
		t.Fatal("pinned after a wrong ID")
	}
	// a pinned vault refuses another ID too
	if err := e.phone.TrustVault(e.phID, otherVaultID(t), ""); !errors.Is(err, vaultops.ErrVaultIDMismatch) {
		t.Fatalf("pinned, wrong ID: %v", err)
	}
}

// optInRemote switches the unsigned org vault at url to signed as the
// laptop (S2 PlanOptIn with the master key of demo/default) and pushes. It
// returns the vault ID and the laptop's signer.
func optInRemote(t *testing.T, url string, mk []byte) (string, vaultops.Signer) {
	t.Helper()
	var id string
	var by vaultops.Signer
	remoteCommit(t, url, "Switch vault to signed", func(d string) {
		v, _ := signedCoreVault(d, layoutOrg)
		ms, err := v.ListMachines()
		if err != nil {
			t.Fatal(err)
		}
		var self *types.MachineInfo
		for _, m := range ms {
			if m.ID == "laptop" {
				self = m
			}
		}
		seed, _ := sign.GenerateSeed()
		if self.Signing, err = members.NewSigningInfo(self, seed); err != nil {
			t.Fatal(err)
		}
		key, _ := sign.NewKeyFromSeed(seed)
		by = vaultops.Signer{MachineID: self.ID, Key: key}
		var ch vaultops.Changes
		id, ch, err = vaultops.PlanOptIn(vaultops.OptInInput{Projects: []vaultops.Vault{v}, Layout: members.LayoutOrg,
			MasterKeys: map[string][]byte{"demo/default": mk}, By: by, Self: self})
		if err != nil {
			t.Fatal(err)
		}
		if err := vaultops.Apply(ch); err != nil {
			t.Fatal(err)
		}
	})
	return id, by
}

func headSubject(t *testing.T, url string) string {
	t.Helper()
	r, err := git.PlainOpen(fresh(t, url))
	if err != nil {
		t.Fatal(err)
	}
	h, _ := r.Head()
	c, err := r.CommitObject(h.Hash())
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(c.Message)
}

func TestTrustVaultPublishesPendingSigningKey(t *testing.T) {
	e := setupOrg(t, true)
	mk, _, err := e.lap.masterKey(e.lapID, "demo", "default")
	if err != nil {
		t.Fatal(err)
	}
	id, _ := optInRemote(t, e.url, mk)
	pi := e.phoneI
	if err := e.phone.Sync(e.phID); err != nil && !errors.Is(err, vaultops.ErrNotPinned) {
		t.Fatal(err)
	}
	vs := getVaultStatus(t, e.phone, e.phID)
	if !vs.Signed || vs.Pinned || !vs.Switched || vs.VaultID != id || vs.status(pi.id) != statusPending || vs.status("laptop") != statusMember {
		t.Fatalf("status %+v", vs)
	}
	_, err = e.phone.ListKeys(e.phID, "demo", "default")
	checkConfirmFirst(t, err)
	if err := e.phone.TrustVault(e.phID, otherVaultID(t), pi.id); !errors.Is(err, vaultops.ErrVaultIDMismatch) {
		t.Fatalf("wrong ID: %v", err)
	}
	if err := e.phone.TrustVault(e.phID, id, pi.id); err != nil {
		t.Fatal(err)
	}
	if s := headSubject(t, e.url); s != "pqvolt: publish signing key of "+pi.id {
		t.Fatalf("head %q", s)
	}
	data, err := os.ReadFile(filepath.Join(fresh(t, e.url), "machines", pi.id+".json"))
	if err != nil {
		t.Fatal(err)
	}
	m, pub, err := members.VerifyMachineFile(data, pi.id, id)
	if err != nil {
		t.Fatal(err)
	}
	local, err := e.phone.readLocalSeed(e.phID, pi.id)
	if err != nil || local == nil || *local != *m.Signing.WrappedSeed {
		t.Fatalf("local seed %v %v", local, err)
	}
	vs = getVaultStatus(t, e.phone, e.phID)
	if !vs.Pinned || vs.status(pi.id) != statusPending || vs.fp(pi.id) != pub.Fingerprint() {
		t.Fatalf("after trust %+v", vs)
	}
	// the published key opens with the device's own keys only (no unseal of
	// anything else is needed for it to exist)
	if m.Signing.WrappedSeed.Classical.PublicKeyFingerprint != m.Fingerprint || m.Signing.WrappedSeed.PQ.PublicKeyFingerprint != m.PQ.Fingerprint {
		t.Fatal("seed not wrapped to the device's keys")
	}
	// again: nothing new is published
	before := headSubject(t, e.url)
	if err := e.phone.TrustVault(e.phID, id, pi.id); err != nil {
		t.Fatal(err)
	}
	if n := commitCount(t, fresh(t, e.url)); headSubject(t, e.url) != before || n == 0 {
		t.Fatalf("republished (%d commits)", n)
	}
	if k := js(t)(e.phone.ListKeys(e.phID, "demo", "default")); len(k) != 1 {
		t.Fatalf("keys %v", k)
	}
}

func TestSignedPathsBothLayouts(t *testing.T) {
	for _, nested := range []bool{true, false} {
		e := setupSignedProject(t, nested)
		if k := js(t)(e.phone.ListKeys(e.phID, "", "default")); len(k) != 1 || k[0] != "API_KEY" {
			t.Fatalf("nested=%v keys %v", nested, k)
		}
		sr, err := e.phone.signedFor(e.phID, "")
		if err != nil || sr == nil {
			t.Fatalf("nested=%v open: %v", nested, err)
		}
		wantRoot := filepath.Join(".nvolt", ".nvolt")
		if !nested {
			wantRoot = filepath.Join(e.phID, ".nvolt")
		}
		if !strings.HasSuffix(sr.sv.Root, wantRoot) {
			t.Fatalf("nested=%v root %s", nested, sr.sv.Root)
		}
		for abs, lp := range map[string]string{
			filepath.Join(sr.sv.SecretsDir, "default", "API_KEY.enc.json"): "secrets/default/API_KEY.enc.json",
			filepath.Join(sr.sv.WrappedKeysDir, "default", "laptop.json"):  "wrapped_keys/default/laptop.json",
			filepath.Join(sr.sv.MachinesDir, "laptop.json"):                "machines/laptop.json",
			filepath.Join(sr.sv.Root, "keyinfo", "default.json"):           "keyinfo/default.json",
			filepath.Join(sr.sv.Root, members.Dir, members.GenesisFile):    "members/genesis.json",
		} {
			got, err := sr.sv.LogicalPath(abs)
			if err != nil || got != lp {
				t.Fatalf("nested=%v %s: %q %v", nested, abs, got, err)
			}
			if err := sr.sv.VerifyFile(abs); err != nil {
				t.Fatalf("nested=%v verify %s: %v", nested, lp, err)
			}
		}
		if vs := getVaultStatus(t, e.phone, e.phID); !vs.Pinned || vs.VaultID != e.vaultID {
			t.Fatalf("nested=%v status %+v", nested, vs)
		}
	}
}

func TestParseLinkVaultID(t *testing.T) {
	id := otherVaultID(t)
	l, err := link.BuildWith("https://github.com/org/repo", id, "")
	if err != nil {
		t.Fatal(err)
	}
	s, err := ParseLink(l)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]string
	if err := json.Unmarshal([]byte(s), &got); err != nil || got["vault_id"] != id || got["repo"] != "https://github.com/org/repo" {
		t.Fatalf("%s %v", s, err)
	}
}

func TestUnsignedRepoStatus(t *testing.T) {
	e := setupOrg(t, false)
	s, err := e.phone.VaultStatus(e.phID)
	if err != nil || s != `{"signed":false,"vault_id":"","short":"","pinned":false,"switched":false,"members":[]}` {
		t.Fatalf("%s %v", s, err)
	}
	if err := e.phone.TrustVault(e.phID, otherVaultID(t), ""); err == nil {
		t.Fatal("TrustVault on an unsigned vault")
	}
	// nothing written for unsigned vaults
	if _, err := os.Stat(filepath.Join(e.phone.dataDir, "trust")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("trust dir for an unsigned vault: %v", err)
	}
	b, _ := os.ReadFile(filepath.Join(e.phone.dataDir, reposFile))
	if strings.Contains(string(b), "vault_id") || strings.Contains(string(b), "signed_at_add") {
		t.Fatalf("repos.json %s", b)
	}
}
