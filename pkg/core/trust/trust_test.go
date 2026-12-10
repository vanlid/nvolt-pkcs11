package trust

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/signedfile"
	"github.com/iluxav/nvolt/pkg/types"
)

func key(t *testing.T) *sign.PrivateKey {
	t.Helper()
	s, err := sign.GenerateSeed()
	if err != nil {
		t.Fatal(err)
	}
	k, err := sign.NewKeyFromSeed(s)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func member(id string, k *sign.PrivateKey, cfp, pqfp string) members.Member {
	p := members.PublicOf(k.Public())
	return members.Member{MachineID: id, Signing: &p, PublicKeyFP: cfp, PQFP: pqfp}
}

type vault struct {
	t     *testing.T
	id    string
	files map[string][]byte
	a     *sign.PrivateKey
}

func newVault(t *testing.T, gm ...members.Member) *vault {
	t.Helper()
	a := key(t)
	ms := append([]members.Member{member("a", a, "SHA256:ca", "SHA256:pa")}, gm...)
	data, id, err := members.BuildGenesis(members.Genesis{Layout: members.LayoutOrg, Members: ms}, key(t))
	if err != nil {
		t.Fatal(err)
	}
	return &vault{t: t, id: id, files: map[string][]byte{members.GenesisFile: data}, a: a}
}

func (v *vault) add(rec any) string {
	v.t.Helper()
	name, data, err := members.BuildRecord(rec, v.id, "a", v.a)
	if err != nil {
		v.t.Fatal(err)
	}
	v.files[name] = data
	h, _ := signedfile.Hash(data)
	return h
}

func (v *vault) state() *members.State {
	v.t.Helper()
	st, err := members.ResolveFiles(v.files, v.id, nil)
	if err != nil {
		v.t.Fatal(err)
	}
	return st
}

func TestLocationKeyForms(t *testing.T) {
	want := "remote:github.com/acme/vault"
	for _, u := range []string{
		"https://github.com/acme/vault",
		"https://github.com/acme/vault.git",
		"https://github.com/acme/vault/",
		"https://GitHub.com/acme/vault.git/",
		"git@github.com:acme/vault.git",
		"ssh://git@github.com/acme/vault",
		"https://user:token@github.com/acme/vault.git",
	} {
		if got := LocationKey(u, "", "/x"); got != want {
			t.Errorf("%s: %s", u, got)
		}
	}
	if got := LocationKey("git@github.com:acme/app.git", ".nvolt", "/p"); got != "remote:github.com/acme/app#.nvolt" {
		t.Fatal(got)
	}
	if got := LocationKey("", "", "/home/u/vault"); got != "path:/home/u/vault" {
		t.Fatal(got)
	}
	if got := LocationKey("", ".nvolt", "/home/u/app"); got != "path:/home/u/app#.nvolt" {
		t.Fatal(got)
	}
	if n := FileName(want); len(n) != 37 || n[32:] != ".json" {
		t.Fatal(n)
	}
}

func TestPinRefusesOtherID(t *testing.T) {
	s := New("remote:x/y")
	id1, id2 := sign.VaultID(key(t).Public()), sign.VaultID(key(t).Public())
	if err := s.Pin(id1); err != nil || s.Pinned() != id1 {
		t.Fatal(err)
	}
	if err := s.Pin(id1); err != nil {
		t.Fatal(err)
	}
	err := s.Pin(id2)
	if !errors.Is(err, members.ErrVaultIDMismatch) || s.Pinned() != id1 {
		t.Fatalf("got %v", err)
	}
	if err := s.Pin("bogus"); err == nil {
		t.Fatal("invalid ID pinned")
	}
}

func TestCheckMachinesKeyChangeRefused(t *testing.T) {
	v := newVault(t)
	s := New("l")
	if ch, err := s.CheckMachines(v.state(), nil); err != nil || !ch {
		t.Fatal(ch, err)
	}
	// Another vault content where "a" has another signing key (forged
	// genesis of a fork at the same location would fail the vault ID; here
	// the same ID with a different key via another state).
	v2 := newVault(t)
	_, err := s.CheckMachines(v2.state(), nil)
	want := "signed vault: machine a changed its key without a change signed by its previous key"
	if !errors.Is(err, members.ErrKeyChanged) || err.Error() != want {
		t.Fatalf("got %v", err)
	}
}

func TestCheckMachinesReadmitAllowsNewKey(t *testing.T) {
	b := key(t)
	v := newVault(t)
	v.add(&members.Vouch{Member: member("b", b, "SHA256:cb", "SHA256:pb")})
	s := New("l")
	if _, err := s.CheckMachines(v.state(), nil); err != nil {
		t.Fatal(err)
	}
	rh := v.add(&members.Removal{Member: member("b", b, "SHA256:cb", "SHA256:pb")})
	if _, err := s.CheckMachines(v.state(), nil); err != nil {
		t.Fatal(err)
	}
	if s.Removals[rh].MachineID != "b" || s.Removals[rh].SigningFP != b.Public().Fingerprint() {
		t.Fatalf("removal not remembered: %v", s.Removals)
	}
	b2 := key(t)
	v.add(&members.Readmit{Member: member("b", b2, "SHA256:cb", "SHA256:pb2"), Removal: rh})
	if _, err := s.CheckMachines(v.state(), nil); err != nil {
		t.Fatal(err)
	}
	if s.Machines["b"].SigningFP != b2.Public().Fingerprint() {
		t.Fatal("new key not learnt")
	}
	// Another branch of the same vault where b is vouched with yet another
	// key (no removal, no readmit) is refused.
	v3 := &vault{t: t, id: v.id, a: v.a, files: map[string][]byte{members.GenesisFile: v.files[members.GenesisFile]}}
	v3.add(&members.Vouch{Member: member("b", key(t), "SHA256:cb", "SHA256:pb")})
	_, err := s.CheckMachines(v3.state(), nil)
	if !errors.Is(err, members.ErrKeyChanged) || err.Error() != "signed vault: machine b changed its key without a change signed by its previous key" {
		t.Fatalf("got %v", err)
	}
}

func TestCheckMachinesLearnsUpgrade(t *testing.T) {
	v := newVault(t)
	s := New("l")
	st := v.state()
	if _, err := s.CheckMachines(st, nil); err != nil {
		t.Fatal(err)
	}
	fp := st.Machines["a"].Member.SigningFP()
	m := &types.MachineInfo{ID: "a", Fingerprint: "SHA256:ca", PQ: &types.PQInfo{Fingerprint: "SHA256:pa-new"},
		Signing: &types.SigningInfo{Fingerprint: fp}}
	ch, err := s.CheckMachines(st, map[string]*types.MachineInfo{"a": m})
	if err != nil || !ch || s.Machines["a"].PQFP != "SHA256:pa-new" {
		t.Fatal(ch, err, s.Machines["a"])
	}
	// Without the file nothing is unlearnt.
	if ch, _ := s.CheckMachines(st, nil); ch || s.Machines["a"].PQFP != "SHA256:pa-new" {
		t.Fatal("reverted")
	}
}

func TestEnvChainNewer(t *testing.T) {
	s := New("l")
	if ch, err := s.CheckEnv("app/prod", []string{"k1"}); err != nil || !ch {
		t.Fatal(ch, err)
	}
	if ch, err := s.CheckEnv("app/prod", []string{"k1", "k2"}); err != nil || !ch {
		t.Fatal(ch, err)
	}
	if got := s.Envs["app/prod"]; len(got) != 2 || got[1] != "k2" {
		t.Fatal(got)
	}
	if ch, err := s.CheckEnv("app/prod", []string{"k1", "k2"}); err != nil || ch {
		t.Fatal(ch, err)
	}
}

func TestEnvChainOlderBranch(t *testing.T) {
	s := New("l")
	s.CheckEnv("e", []string{"k1", "k2", "k3"})
	if ch, err := s.CheckEnv("e", []string{"k1", "k2"}); err != nil || ch {
		t.Fatal(ch, err)
	}
	if len(s.Envs["e"]) != 3 {
		t.Fatal("older branch shortened memory")
	}
}

func TestEnvChainFork(t *testing.T) {
	s := New("l")
	s.CheckEnv("app/prod", []string{"k1", "k2"})
	_, err := s.CheckEnv("app/prod", []string{"k1", "kX"})
	if !errors.Is(err, members.ErrEnvFork) || !errors.Is(err, members.ErrUnverified) ||
		err.Error() != "signed vault: environment app/prod changed its key without a handover from the previous key" {
		t.Fatalf("got %v", err)
	}
}

func TestEnvChainRecreateRefused(t *testing.T) {
	s := New("l")
	s.CheckEnv("prod", []string{"k1"})
	if _, err := s.CheckEnv("prod", []string{"k9"}); !errors.Is(err, members.ErrEnvFork) {
		t.Fatalf("got %v", err)
	}
}

func TestSaveLoadRoundTripPerms(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "trust")
	p := filepath.Join(dir, FileName("remote:x/y"))
	s, err := Load(p)
	if err != nil || s.V != 1 || s.Pinned() != "" {
		t.Fatal(s, err)
	}
	s.Location = "remote:x/y"
	id := sign.VaultID(key(t).Public())
	s.Pin(id)
	s.CheckEnv("e", []string{"k1"})
	s.Machines["a"] = Known{SigningFP: "s", PublicKeyFP: "c", PQFP: "p"}
	s.Removals["sha256:00"] = members.RememberedRemoval{MachineID: "b", SigningFP: "x"}
	if err := s.Save(p); err != nil {
		t.Fatal(err)
	}
	got, err := Load(p)
	if err != nil || got.VaultID != id || got.Location != "remote:x/y" || got.Machines["a"].PQFP != "p" ||
		got.Removals["sha256:00"].MachineID != "b" || got.Envs["e"][0] != "k1" {
		t.Fatal(got, err)
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(p)
		di, _ := os.Stat(dir)
		if fi.Mode().Perm() != 0o600 || di.Mode().Perm() != 0o700 {
			t.Fatalf("perms %v %v", fi.Mode(), di.Mode())
		}
	}
}

func TestUpgradeKeepsSigningKey(t *testing.T) {
	a := key(t)
	v := &vault{t: t, a: a}
	ms := []members.Member{member("a", a, "SHA256:ca", "SHA256:pa")}
	g, id, err := members.BuildGenesis(members.Genesis{Layout: members.LayoutOrg, Members: ms}, key(t))
	if err != nil {
		t.Fatal(err)
	}
	v.id, v.files = id, map[string][]byte{members.GenesisFile: g}
	s := New("l")
	st := v.state()
	if _, err := s.CheckMachines(st, nil); err != nil {
		t.Fatal(err)
	}
	// The machine file after `machine upgrade`: new pq key, same signing key.
	up := &types.MachineInfo{ID: "a", Fingerprint: "SHA256:ca", PQ: &types.PQInfo{Fingerprint: "SHA256:pa2", Replaces: []string{"SHA256:pa"}},
		Signing: &types.SigningInfo{Fingerprint: a.Public().Fingerprint()}}
	if ch, err := s.CheckMachines(st, map[string]*types.MachineInfo{"a": up}); err != nil || !ch || s.Machines["a"].PQFP != "SHA256:pa2" {
		t.Fatal(ch, err, s.Machines["a"])
	}
}

func TestNewSigningKeySameIDRefused(t *testing.T) {
	v := newVault(t)
	s := New("l")
	b := key(t)
	v.add(&members.Vouch{Member: member("b", b, "SHA256:cb", "SHA256:pb")})
	if _, err := s.CheckMachines(v.state(), nil); err != nil {
		t.Fatal(err)
	}
	// pq seed lost, new signing seed, same ID: another branch vouches the new
	// key without a removal + readmit.
	v2 := &vault{t: t, id: v.id, a: v.a, files: map[string][]byte{members.GenesisFile: v.files[members.GenesisFile]}}
	v2.add(&members.Vouch{Member: member("b", key(t), "SHA256:cb", "SHA256:pb2")})
	if _, err := s.CheckMachines(v2.state(), nil); !errors.Is(err, members.ErrKeyChanged) {
		t.Fatalf("got %v", err)
	}
	// With the removal and a readmit referencing it, the new key is accepted.
	rh := v.add(&members.Removal{Member: member("b", b, "SHA256:cb", "SHA256:pb")})
	b2 := key(t)
	v.add(&members.Readmit{Member: member("b", b2, "SHA256:cb", "SHA256:pb2"), Removal: rh})
	if _, err := s.CheckMachines(v.state(), nil); err != nil || s.Machines["b"].SigningFP != b2.Public().Fingerprint() {
		t.Fatal(err)
	}
}
