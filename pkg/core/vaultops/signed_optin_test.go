package vaultops

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/trust"
)

// optFix is an unsigned hybrid org vault (or project vault) with machines A
// (P-256, has a signing block: the opting-in machine) and B (RSA, no signing
// block yet), projects × envs each with a wrap for A and B and one secret.
type optFix struct {
	projects []Vault
	a, b     *sMach
	keys     map[string][]byte
	layout   string
}

func newOptFix(t *testing.T, layout string, projects, envs []string) *optFix {
	t.Helper()
	f := &optFix{keys: map[string][]byte{}, layout: layout}
	f.a = signedMachine(t, "mach-a", "p256")
	f.b = signedMachine(t, "mach-b", "rsa")
	f.b.m.Signing = nil // B has not run 1.0.25.3 yet
	var root string
	for i, p := range projects {
		var v Vault
		switch {
		case layout == members.LayoutProject:
			v = newProjectVault(t)
		case i == 0:
			v = newOrgVault(t, p)
			root = filepath.Dir(v.MachinesDir)
		default:
			v = Vault{MachinesDir: filepath.Join(root, "machines"), WrappedKeysDir: filepath.Join(root, p, "wrapped_keys"),
				SecretsDir: filepath.Join(root, p, "secrets"), Project: p}
		}
		f.projects = append(f.projects, v)
	}
	unsignedA := *f.a.m
	unsignedA.Signing = nil
	saveMachine(t, f.projects[0], &unsignedA)
	saveMachine(t, f.projects[0], f.b.m)
	for _, v := range f.projects {
		for _, env := range envs {
			mk := masterKey(t)
			f.keys[labelOf(v.Project, env)] = mk
			for _, m := range []*sMach{f.a, f.b} {
				if err := v.WrapFor(m.m, env, mk, "mach-a"); err != nil {
					t.Fatal(err)
				}
			}
			p := filepath.Join(v.SecretsDir, env, "API_KEY.enc.json")
			os.MkdirAll(filepath.Dir(p), 0o755)
			os.WriteFile(p, sealSecret(t, mk, "v-"+v.Project+"-"+env), 0o644)
			os.WriteFile(v.KeyInfoPath(), []byte(`{"version":1,"key_id":"abc","created_at":"2026-01-01T00:00:00Z"}`), 0o644)
		}
	}
	return f
}

func (f *optFix) input() OptInInput {
	return OptInInput{Projects: f.projects, Layout: f.layout, MasterKeys: f.keys, By: f.a.signer(), Self: f.a.m}
}

func (f *optFix) open(t *testing.T, id string, v Vault) *Signed {
	t.Helper()
	tr := trust.New("l")
	tr.Pin(id)
	s, err := OpenSigned(v, tr)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestOptInConvertsEverything(t *testing.T) {
	f := newOptFix(t, members.LayoutOrg, []string{"app", "web"}, []string{"prod", "staging"})
	// A pending removal in app/prod moves to rotation-pending/prod.json.
	if err := Apply(Changes{Pending: []PendingRemoval{{Vault: f.projects[0], Env: "prod",
		Removal: Removal{MachineID: "gone", RemovedAt: time.Now().UTC().Truncate(time.Second), RemovedBy: "mach-a"}}}}); err != nil {
		t.Fatal(err)
	}
	id, ch, err := PlanOptIn(f.input())
	if err != nil {
		t.Fatal(err)
	}
	if err := Apply(ch); err != nil {
		t.Fatal(err)
	}
	for _, v := range f.projects {
		if exists(v.KeyInfoPath()) || exists(v.PendingPath()) {
			t.Fatal("old keyinfo/pending files left")
		}
		s := f.open(t, id, v)
		if s.State.StatusOf(f.a.m.ID) != members.StatusMember || s.State.StatusOf(f.b.m.ID) != members.StatusPending {
			t.Fatal("membership")
		}
		files, err := s.allFiles()
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range files {
			if err := s.VerifyFile(p); err != nil {
				t.Fatal(err)
			}
		}
		for _, env := range []string{"prod", "staging"} {
			mk := f.keys[labelOf(v.Project, env)]
			if got, err := s.RevealSecret(env, "API_KEY", mk); err != nil || got != "v-"+v.Project+"-"+env {
				t.Fatal(got, err)
			}
			// The pending member B can read (wraps verified, signed by A).
			if got, err := s.Unwrap(env, f.b.m.ID, f.b.ck, f.b.pq); err != nil || !bytes.Equal(got, mk) {
				t.Fatal(err)
			}
		}
	}
	s := f.open(t, id, f.projects[0])
	if p, err := s.RotationPending("prod"); err != nil || len(p) != 1 || p[0].MachineID != "gone" {
		t.Fatal(p, err)
	}
}

func TestOptInRefusesMissingAccess(t *testing.T) {
	f := newOptFix(t, members.LayoutOrg, []string{"app", "web"}, []string{"prod"})
	delete(f.keys, "web/prod")
	_, _, err := PlanOptIn(f.input())
	if err == nil || err.Error() != "the opting-in machine has no access to: web/prod" {
		t.Fatalf("got %v", err)
	}
}

func TestOptInRefusesNoPQ(t *testing.T) {
	f := newOptFix(t, members.LayoutProject, []string{""}, []string{"prod"})
	c := p256Machine(t, "mach-c", false)
	saveMachine(t, f.projects[0], c.m)
	_, _, err := PlanOptIn(f.input())
	if err == nil || err.Error() != "signed vaults need a pq key on every machine: mach-c (run 'pqvolt machine upgrade' on them)" {
		t.Fatalf("got %v", err)
	}
}

func TestOptInRefusesV1Wrap(t *testing.T) {
	f := newOptFix(t, members.LayoutProject, []string{""}, []string{"prod"})
	c := rsaMachine(t, "mach-c", false)
	saveMachine(t, f.projects[0], c.m)
	_, _, err := PlanOptIn(f.input())
	if err == nil || !strings.Contains(err.Error(), "signed vaults need a pq key") {
		t.Fatalf("got %v", err)
	}
	// With a pq key in the machine file but a v1 wrap left from before.
	os.Remove(filepath.Join(f.projects[0].MachinesDir, "mach-c.json"))
	if err := f.projects[0].WrapFor(c.m, "prod", f.keys["prod"], "mach-a"); err != nil {
		t.Fatal(err)
	}
	addPQ(t, c)
	saveMachine(t, f.projects[0], c.m)
	_, _, err = PlanOptIn(f.input())
	if err == nil || err.Error() != "rewrap first: wrapped_keys/prod/mach-c.json (pqvolt rotate)" {
		t.Fatalf("got %v", err)
	}
}

func optedIn(t *testing.T) (*optFix, string) {
	t.Helper()
	f := newOptFix(t, members.LayoutProject, []string{""}, []string{"prod"})
	id, ch, err := PlanOptIn(f.input())
	if err != nil {
		t.Fatal(err)
	}
	if err := Apply(ch); err != nil {
		t.Fatal(err)
	}
	return f, id
}

func TestOptInPendingMemberCannotSign(t *testing.T) {
	f, id := optedIn(t)
	s := f.open(t, id, f.projects[0])
	want := "signed vault: machine mach-b is pending: a member must vouch for its signing key first (pqvolt machine vouch mach-b)"
	if _, err := s.PutSecret("prod", "X", "v", f.keys["prod"], f.b.signer()); err == nil || err.Error() != want {
		t.Fatalf("got %v", err)
	}
	// A file signed with B's key is refused the same way.
	raw, _ := SealSecretV3(f.keys["prod"], "", "prod", "X", "v")
	ek, _ := sign.EnvKeyFromMaster(f.keys["prod"])
	data, _ := s.signFile(raw, "secrets/prod/X.enc.json", f.b.signer(), ek)
	p := filepath.Join(f.projects[0].SecretsDir, "prod", "X.enc.json")
	os.WriteFile(p, data, 0o644)
	if err := f.open(t, id, f.projects[0]).VerifyFile(p); err == nil || err.Error() != want || !errors.Is(err, ErrUnverified) {
		t.Fatalf("got %v", err)
	}
}

func TestOptInPendingThenVouched(t *testing.T) {
	f, id := optedIn(t)
	v := f.projects[0]
	// B runs 1.0.25.3: makes its signing key and self-signs its machine file.
	f.b.newSigning(t)
	os.WriteFile(filepath.Join(v.MachinesDir, f.b.m.ID+".json"), f.b.machineFile(t, id), 0o644)
	s := f.open(t, id, v)
	if s.State.StatusOf(f.b.m.ID) != members.StatusPending {
		t.Fatal("still pending until vouched")
	}
	w, err := s.PrepareVouch(f.b.m.ID, f.a.signer(), approvedCode(t, f.b.m))
	if err != nil {
		t.Fatal(err)
	}
	apply(t, w)
	s = f.open(t, id, v)
	if s.State.StatusOf(f.b.m.ID) != members.StatusMember {
		t.Fatal("not a member after vouch")
	}
	if _, err := s.PutSecret("prod", "X", "v", f.keys["prod"], f.b.signer()); err != nil {
		t.Fatal(err)
	}
}

func TestOptInPendingVouchNeedsPinnedKeys(t *testing.T) {
	f, id := optedIn(t)
	v := f.projects[0]
	evil := signedMachine(t, f.b.m.ID, "p256")
	os.WriteFile(filepath.Join(v.MachinesDir, f.b.m.ID+".json"), evil.machineFile(t, id), 0o644)
	if _, err := f.open(t, id, v).PrepareVouch(f.b.m.ID, f.a.signer(), approvedCode(t, evil.m)); err == nil || !strings.Contains(err.Error(), "keys differ from the keys the vault pinned") {
		t.Fatalf("got %v", err)
	}
}

func TestOptInOneWay(t *testing.T) {
	f, _ := optedIn(t)
	if _, _, err := PlanOptIn(f.input()); err == nil || err.Error() != "vault is already signed" {
		t.Fatalf("got %v", err)
	}
}

// A signing block planted in another machine's file before the switch never
// enters genesis: every machine but the opting-in one is pending.
func TestOptInPlantedSigningBlockStaysPending(t *testing.T) {
	f := newOptFix(t, members.LayoutProject, []string{""}, []string{"prod"})
	evil := signedMachine(t, "evil", "p256")
	planted := *f.b.m
	planted.Signing = evil.m.Signing // attacker's signing key in B's file
	saveMachine(t, f.projects[0], &planted)
	id, ch, err := PlanOptIn(f.input())
	if err != nil {
		t.Fatal(err)
	}
	if err := Apply(ch); err != nil {
		t.Fatal(err)
	}
	s := f.open(t, id, f.projects[0])
	if st := s.State.StatusOf(f.b.m.ID); st != members.StatusPending {
		t.Fatalf("B is %s, want pending", st)
	}
	if e := s.State.Machines[f.b.m.ID]; e.Member.Signing != nil {
		t.Fatal("unproven signing key in genesis")
	}
	if _, err := s.PutSecret("prod", "X", "v", f.keys["prod"], Signer{MachineID: f.b.m.ID, Key: evil.key}); err == nil {
		t.Fatal("planted key signed")
	}
}

// Q5 (user ruling 2026-12-11): a pending member keeps the environments it had
// at the switch, but gets no new one until it is vouched; Grant vouches it
// first, which needs its confirmed machine code.
func TestPendingGetsNoNewEnvUntilVouched(t *testing.T) {
	f, id := optedIn(t)
	v := f.projects[0]
	f.b.newSigning(t)
	os.WriteFile(filepath.Join(v.MachinesDir, f.b.m.ID+".json"), f.b.machineFile(t, id), 0o644)
	mk2 := masterKey(t)
	if _, err := f.open(t, id, v).CreateEnv("staging", mk2, f.a.signer(), []string{f.b.m.ID}); err == nil || !strings.Contains(err.Error(), "pending") {
		t.Fatalf("CreateEnv for a pending member: got %v", err)
	}
	ws, err := f.open(t, id, v).CreateEnv("staging", mk2, f.a.signer(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range ws {
		apply(t, w)
	}
	if _, _, err := f.open(t, id, v).Grant("staging", f.b.m.ID, mk2, f.a.signer()); !errors.Is(err, ErrApproval) {
		t.Fatalf("Grant without the code: got %v", err)
	}
	ws, vouched, err := f.open(t, id, v).Grant("staging", f.b.m.ID, mk2, f.a.signer(), approvedCode(t, f.b.m))
	if err != nil || !vouched {
		t.Fatalf("Grant with the code: vouched %v err %v", vouched, err)
	}
	for _, w := range ws {
		apply(t, w)
	}
	s := f.open(t, id, v)
	if s.State.StatusOf(f.b.m.ID) != members.StatusMember {
		t.Fatal("not a member after the vouching grant")
	}
	if _, err := os.Stat(filepath.Join(v.WrappedKeysDir, "staging", f.b.m.ID+".json")); err != nil {
		t.Fatal("no wrap after the vouching grant")
	}
}

// The environments a pending member already holds stay as they are: a grant
// there is a no-op, no vouch needed.
func TestPendingKeepsItsEnvironments(t *testing.T) {
	f, id := optedIn(t)
	ws, vouched, err := f.open(t, id, f.projects[0]).Grant("prod", f.b.m.ID, f.keys["prod"], f.a.signer())
	if err != nil || vouched || len(ws) != 0 {
		t.Fatalf("ws %d vouched %v err %v", len(ws), vouched, err)
	}
}
