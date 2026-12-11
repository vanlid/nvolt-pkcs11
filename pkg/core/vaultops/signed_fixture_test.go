package vaultops

import (
	"encoding/json"
	"github.com/iluxav/nvolt/pkg/types"
	"os"
	"path/filepath"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/signedfile"
	"github.com/iluxav/nvolt/pkg/core/trust"
)

// sMach is a software machine (classical + ML-KEM) with a signing key.
type sMach struct {
	*fixture
	key  *sign.PrivateKey
	seed []byte
}

func signedMachine(t *testing.T, id, kt string) *sMach {
	t.Helper()
	var f *fixture
	if kt == "rsa" {
		f = rsaMachine(t, id, true)
	} else {
		f = p256Machine(t, id, true)
	}
	m := &sMach{fixture: f}
	m.newSigning(t)
	return m
}

func (m *sMach) newSigning(t *testing.T) {
	t.Helper()
	seed, err := sign.GenerateSeed()
	if err != nil {
		t.Fatal(err)
	}
	si, err := members.NewSigningInfo(m.m, seed)
	if err != nil {
		t.Fatal(err)
	}
	m.m.Signing, m.seed = si, seed
	if m.key, err = sign.NewKeyFromSeed(seed); err != nil {
		t.Fatal(err)
	}
}

func (m *sMach) signer() Signer { return Signer{MachineID: m.m.ID, Key: m.key} }

func (m *sMach) member() members.Member {
	p := members.PublicOf(m.key.Public())
	return members.Member{MachineID: m.m.ID, Signing: &p, PublicKeyFP: m.m.Fingerprint, PQFP: m.m.PQ.Fingerprint}
}

// machineFile is m's self-signed machine file in vault vaultID.
func (m *sMach) machineFile(t *testing.T, vaultID string) []byte {
	t.Helper()
	raw, err := members.MarshalMachine(m.m)
	if err != nil {
		t.Fatal(err)
	}
	out, err := members.SignMachineFile(raw, m.m.ID, m.key, vaultID)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// signedFix is a signed vault on disk: machine A (P-256) in genesis, machine
// B (RSA) vouched by A, both self-signed, environment "prod" with key mk.
type signedFix struct {
	t      *testing.T
	v      Vault
	layout string
	id     string
	a, b   *sMach
	env    string
	mk     []byte
	tr     *trust.Store
}

func newSignedBase(t *testing.T, layout string) *signedFix {
	t.Helper()
	f := &signedFix{t: t, layout: layout, env: "prod"}
	if layout == members.LayoutProject {
		f.v = newProjectVault(t)
	} else {
		f.v = newOrgVault(t, "app")
	}
	f.a = signedMachine(t, "mach-a", "p256")
	f.b = signedMachine(t, "mach-b", "rsa")
	rootSeed, _ := sign.GenerateSeed()
	root, _ := sign.NewKeyFromSeed(rootSeed)
	g, id, err := members.BuildGenesis(members.Genesis{Layout: layout, Members: []members.Member{f.a.member()}}, root)
	if err != nil {
		t.Fatal(err)
	}
	f.id = id
	f.write(members.GenesisPath, g)
	f.write("machines/"+f.a.m.ID+".json", f.a.machineFile(t, id))
	f.write("machines/"+f.b.m.ID+".json", f.b.machineFile(t, id))
	if err := EnsureSignedMarker(f.v.MachinesDir); err != nil {
		t.Fatal(err)
	}
	pol, err := buildPolicy(id, f.a.signer())
	if err != nil {
		t.Fatal(err)
	}
	f.write("policy.json", pol)
	f.tr = trust.New("test")
	if err := f.tr.Pin(id); err != nil {
		t.Fatal(err)
	}
	return f
}

// newSignedFixture: base + B vouched + keyinfo for prod + wraps for A and B
// + secret API_KEY ("s3cret", written by A).
func newSignedFixture(t *testing.T, layout string) *signedFix {
	t.Helper()
	f := newSignedBase(t, layout)
	f.addRecord(&members.Vouch{Member: f.b.member()}, f.a)
	f.mk = masterKey(t)
	s := f.open()
	lp := s.prefix() + "keyinfo/prod.json"
	ki, err := BuildKeyInfo(f.v.Project, f.env, f.mk, nil, nil, f.a.signer(), f.id, lp)
	if err != nil {
		t.Fatal(err)
	}
	f.write(lp, ki)
	for _, m := range []*sMach{f.a, f.b} {
		ws, _, err := f.open().Grant(f.env, m.m.ID, f.mk, f.a.signer())
		if err != nil {
			t.Fatal(err)
		}
		apply(t, ws...)
	}
	w, err := f.open().PutSecret(f.env, "API_KEY", "s3cret", f.mk, f.a.signer())
	if err != nil {
		t.Fatal(err)
	}
	f.write(f.lp("secrets/prod/API_KEY.enc.json"), w.Data)
	return f
}

func (f *signedFix) root() string { return filepath.Dir(f.v.MachinesDir) }

func (f *signedFix) abs(lp string) string { return filepath.Join(f.root(), filepath.FromSlash(lp)) }

func (f *signedFix) write(lp string, data []byte) {
	f.t.Helper()
	p := f.abs(lp)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func (f *signedFix) read(lp string) []byte {
	f.t.Helper()
	b, err := os.ReadFile(f.abs(lp))
	if err != nil {
		f.t.Fatal(err)
	}
	return b
}

func (f *signedFix) addRecord(rec any, by *sMach) string {
	f.t.Helper()
	name, data, err := members.BuildRecord(rec, f.id, by.m.ID, by.key)
	if err != nil {
		f.t.Fatal(err)
	}
	f.write(members.RecordPath(name), data)
	return name
}

func (f *signedFix) recordHash(name string) string {
	h, _ := signedfile.Hash(f.read(members.RecordPath(name)))
	return h
}

func (f *signedFix) open() *Signed {
	f.t.Helper()
	s, err := OpenSigned(f.v, f.tr)
	if err != nil {
		f.t.Fatal(err)
	}
	return s
}

// lp returns the logical path of a project file ("<project>/" prefix in an
// org vault).
func (f *signedFix) lp(rel string) string {
	if f.v.Project == "" {
		return rel
	}
	return f.v.Project + "/" + rel
}

// editJSON rewrites a file's top-level members.
func (f *signedFix) editJSON(lp string, edit func(m map[string]any)) {
	f.t.Helper()
	var m map[string]any
	if err := json.Unmarshal(f.read(lp), &m); err != nil {
		f.t.Fatal(err)
	}
	edit(m)
	b, _ := json.Marshal(m)
	f.write(lp, b)
}

func apply(t *testing.T, ws ...SignedWrite) {
	t.Helper()
	if err := Apply(Changes{Writes: ws}); err != nil {
		t.Fatal(err)
	}
}

func layouts() []string { return []string{members.LayoutOrg, members.LayoutProject} }

// approvedCode is the machine code (v2) a member confirms before vouching
// for m (review 25.4 A2).
func approvedCode(t *testing.T, m *types.MachineInfo) string {
	t.Helper()
	c, err := MachineCodeV2(m)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
