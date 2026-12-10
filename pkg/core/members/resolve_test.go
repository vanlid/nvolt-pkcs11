package members

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/signedfile"
)

type resFix struct {
	t     *testing.T
	id    string
	files map[string][]byte
}

func newResFix(t *testing.T, genesis ...*testMachine) *resFix {
	t.Helper()
	var ms []Member
	for _, m := range genesis {
		ms = append(ms, m.member())
	}
	root := newRoot(t)
	data, id, err := BuildGenesis(Genesis{Layout: LayoutOrg, Members: ms}, root)
	if err != nil {
		t.Fatal(err)
	}
	return &resFix{t: t, id: id, files: map[string][]byte{GenesisFile: data}}
}

func (f *resFix) add(rec any, by *testMachine) string {
	f.t.Helper()
	name, data, err := BuildRecord(rec, f.id, by.m.ID, by.key)
	if err != nil {
		f.t.Fatal(err)
	}
	f.files[name] = data
	return name
}

func (f *resFix) hash(name string) string {
	h, _ := signedfile.Hash(f.files[name])
	return h
}

func (f *resFix) resolve() *State {
	f.t.Helper()
	st, err := ResolveFiles(f.files, f.id, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	return st
}

func wantStatus(t *testing.T, st *State, want map[*testMachine]Status) {
	t.Helper()
	for m, s := range want {
		if got := st.StatusOf(m.m.ID); got != s {
			t.Errorf("%s: status %s, want %s (ignored %v)", m.m.ID, got, s, st.Ignored)
		}
	}
}

func hasIgnored(st *State, sub string) bool {
	for _, p := range st.Ignored {
		if strings.Contains(p.Reason, sub) {
			return true
		}
	}
	return false
}

func TestResolveGenesisOnly(t *testing.T) {
	a, b := newMachine(t, "a", "p256"), newMachine(t, "b", "p256")
	f := newResFix(t, a)
	st := f.resolve()
	wantStatus(t, st, map[*testMachine]Status{a: StatusMember, b: StatusUnknown})
	if st.VaultID != f.id || st.Layout != LayoutOrg || len(st.Ignored) != 0 {
		t.Fatalf("%+v", st)
	}
	if k, ok := st.KeyOf(a.m.ID); !ok || !k.Equal(a.key.Public()) {
		t.Fatal("KeyOf")
	}
	if st.Machines[a.m.ID].Via != ViaGenesis {
		t.Fatal("via")
	}
	// Resolve reads the same from a directory.
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, Dir), 0o755)
	for n, d := range f.files {
		os.WriteFile(filepath.Join(root, Dir, n), d, 0o644)
	}
	st2, err := Resolve(root, f.id, nil)
	if err != nil || st2.StatusOf(a.m.ID) != StatusMember {
		t.Fatal(err)
	}
	if _, err := Resolve(t.TempDir(), "", nil); err == nil || err.Error() != "signed vault: members/genesis.json missing" {
		t.Fatalf("got %v", err)
	}
}

func TestResolveVouchChain(t *testing.T) {
	a, b, c := newMachine(t, "a", "p256"), newMachine(t, "b", "p256"), newMachine(t, "c", "rsa")
	f := newResFix(t, a)
	nb := f.add(&Vouch{Member: b.member()}, a)
	nc := f.add(&Vouch{Member: c.member()}, b)
	// Make sure c's vouch (signed by b) sorts before b's vouch: re-roll
	// both records' timestamps until it does (each try is a coin flip).
	for i := 0; f.hash(nc) > f.hash(nb) && i < 200; i++ {
		delete(f.files, nc)
		delete(f.files, nb)
		ts := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(i) * time.Second)
		nb = f.add(&Vouch{Member: b.member(), CreatedAt: ts}, a)
		nc = f.add(&Vouch{Member: c.member(), CreatedAt: ts.Add(time.Hour)}, b)
	}
	if f.hash(nc) > f.hash(nb) {
		t.Fatal("could not build the reverse order")
	}
	st := f.resolve()
	wantStatus(t, st, map[*testMachine]Status{a: StatusMember, b: StatusMember, c: StatusMember})
	if len(st.Accepted) != 2 || len(st.Ignored) != 0 {
		t.Fatalf("%v %v", st.Accepted, st.Ignored)
	}
}

func TestResolveVouchByNonMemberIgnored(t *testing.T) {
	a, b, c := newMachine(t, "a", "p256"), newMachine(t, "b", "p256"), newMachine(t, "c", "p256")
	f := newResFix(t, a)
	n := f.add(&Vouch{Member: c.member()}, b)
	st := f.resolve()
	wantStatus(t, st, map[*testMachine]Status{c: StatusUnknown, b: StatusUnknown})
	if len(st.Ignored) != 1 || st.Ignored[0].Path != RecordPath(n) || st.Ignored[0].Reason != "signer "+b.m.ID+" is not a member" {
		t.Fatalf("%v", st.Ignored)
	}
}

func TestResolveRemoval(t *testing.T) {
	a, b := newMachine(t, "a", "p256"), newMachine(t, "b", "p256")
	f := newResFix(t, a)
	f.add(&Vouch{Member: b.member()}, a)
	rn := f.add(&Removal{Member: b.member(), Access: []string{"app/prod"}}, a)
	st := f.resolve()
	wantStatus(t, st, map[*testMachine]Status{a: StatusMember, b: StatusRemoved})
	if e := st.Machines[b.m.ID]; len(e.Removed) != 1 || e.Removed[0] != f.hash(rn) {
		t.Fatalf("%+v", e)
	}
	if _, ok := st.KeyOf(b.m.ID); ok {
		t.Fatal("removed key returned as current")
	}
	err := st.SignerOK(b.m.ID, "sha256:00", "app/secrets/prod/X.enc.json")
	want := "signed vault: app/secrets/prod/X.enc.json: signer " + b.m.ID + " was removed (removal " + H12(f.hash(rn)) + ") and this file is not listed in that removal"
	if err == nil || err.Error() != want || !errors.Is(err, ErrUnverified) {
		t.Fatalf("got %v", err)
	}
	if len(st.Outstanding(b.m.ID)) != 1 {
		t.Fatal("outstanding")
	}
}

func TestRemovedVouchReplayRefused(t *testing.T) {
	a, b := newMachine(t, "a", "p256"), newMachine(t, "b", "p256")
	f := newResFix(t, a)
	vn := f.add(&Vouch{Member: b.member()}, a)
	f.add(&Removal{Member: b.member()}, a)
	// Copied back under a new name: refused by name.
	f.files["vouch-"+b.m.ID+"-0000000000000000.json"] = f.files[vn]
	st := f.resolve()
	wantStatus(t, st, map[*testMachine]Status{b: StatusRemoved})
	if !hasIgnored(st, "record name does not match its content") {
		t.Fatalf("%v", st.Ignored)
	}
	// A fresh vouch for the removed key by a member: still removed.
	f.add(&Vouch{Member: b.member(), CreatedAt: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}, a)
	wantStatus(t, f.resolve(), map[*testMachine]Status{b: StatusRemoved})
	// A vouch for another key under the removed ID: ignored.
	b2 := newMachine(t, "b", "p256")
	b2.m.ID = b.m.ID
	f.add(&Vouch{Member: b2.member()}, a)
	st = f.resolve()
	wantStatus(t, st, map[*testMachine]Status{b: StatusRemoved})
	if !hasIgnored(st, "vouch for removed machine "+b.m.ID+": re-admission needed") {
		t.Fatalf("%v", st.Ignored)
	}
}

func TestResolveReadmitNeedsRemovalHash(t *testing.T) {
	a, b := newMachine(t, "a", "p256"), newMachine(t, "b", "p256")
	f := newResFix(t, a)
	f.add(&Vouch{Member: b.member()}, a)
	f.add(&Removal{Member: b.member()}, a)
	fake := "sha256:" + strings.Repeat("ab", 32)
	n := f.add(&Readmit{Member: b.member(), Removal: fake}, a)
	st := f.resolve()
	wantStatus(t, st, map[*testMachine]Status{b: StatusRemoved})
	found := false
	for _, p := range st.Ignored {
		if p.Path == RecordPath(n) && p.Reason == "readmit references unknown removal "+H12(fake) {
			found = true
		}
	}
	if !found {
		t.Fatalf("%v", st.Ignored)
	}
}

func TestResolveReadmitNewKeys(t *testing.T) {
	a, b := newMachine(t, "a", "p256"), newMachine(t, "b", "p256")
	f := newResFix(t, a)
	f.add(&Vouch{Member: b.member()}, a)
	rn := f.add(&Removal{Member: b.member()}, a)
	// b lost its pq seed: same ID, new keys.
	b2 := newMachine(t, "b", "p256")
	b2.m.ID = b.m.ID
	xn := f.add(&Readmit{Member: b2.member(), Removal: f.hash(rn)}, a)
	st := f.resolve()
	wantStatus(t, st, map[*testMachine]Status{b: StatusMember})
	k, ok := st.KeyOf(b.m.ID)
	if !ok || !k.Equal(b2.key.Public()) {
		t.Fatal("new key not installed")
	}
	if st.Machines[b.m.ID].Via != f.hash(xn) || st.Readmits[f.hash(xn)] == nil {
		t.Fatal("via readmit")
	}
	// The old key stays out even with a new vouch for it.
	f.add(&Vouch{Member: b.member(), CreatedAt: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}, a)
	st = f.resolve()
	if k, ok := st.KeyOf(b.m.ID); !ok || !k.Equal(b2.key.Public()) {
		t.Fatalf("old key came back: %v", st.Ignored)
	}
}

func TestResolveKeepList(t *testing.T) {
	a, b, c, d := newMachine(t, "a", "p256"), newMachine(t, "b", "p256"), newMachine(t, "c", "p256"), newMachine(t, "d", "p256")
	f := newResFix(t, a)
	f.add(&Vouch{Member: b.member()}, a)
	cn := f.add(&Vouch{Member: c.member()}, b) // kept
	fh, _ := signedfile.FileHash(f.files[cn])
	f.add(&Removal{Member: b.member(), Keep: []Kept{{RecordPath(cn), fh}}}, a)
	dn := f.add(&Vouch{Member: d.member()}, b) // after the removal: not kept
	st := f.resolve()
	wantStatus(t, st, map[*testMachine]Status{b: StatusRemoved, c: StatusMember, d: StatusUnknown})
	if _, ok := st.Accepted[RecordPath(dn)]; ok {
		t.Fatal("vouch by removed key accepted")
	}
	// Files: kept path+hash valid, another hash refused.
	if err := st.SignerOK(b.m.ID, fh, RecordPath(cn)); err != nil {
		t.Fatal(err)
	}
	if err := st.SignerOK(b.m.ID, "sha256:"+strings.Repeat("0", 64), RecordPath(cn)); err == nil {
		t.Fatal("other content accepted")
	}
}

func TestRemovalRememberedAfterFileDeleted(t *testing.T) {
	a, b := newMachine(t, "a", "p256"), newMachine(t, "b", "p256")
	f := newResFix(t, a)
	f.add(&Vouch{Member: b.member()}, a)
	rn := f.add(&Removal{Member: b.member()}, a)
	h := f.hash(rn)
	st := f.resolve()
	fp := b.key.Public().Fingerprint()
	if rm := st.Removals[h]; rm == nil || rm.Member.SigningFP() != fp {
		t.Fatal("removal not listed")
	}
	delete(f.files, rn)
	if got := f.resolve().StatusOf(b.m.ID); got != StatusMember {
		t.Fatalf("without memory the file deletion restores b: %s", got)
	}
	st, err := ResolveFiles(f.files, f.id, map[string]RememberedRemoval{h: {MachineID: b.m.ID, SigningFP: fp}})
	if err != nil {
		t.Fatal(err)
	}
	wantStatus(t, st, map[*testMachine]Status{b: StatusRemoved})
	// Only a readmit referencing it clears it.
	b2 := newMachine(t, "b", "p256")
	b2.m.ID = b.m.ID
	f.add(&Readmit{Member: b2.member(), Removal: h}, a)
	st, _ = ResolveFiles(f.files, f.id, map[string]RememberedRemoval{h: {MachineID: b.m.ID, SigningFP: fp}})
	if k, ok := st.KeyOf(b.m.ID); !ok || !k.Equal(b2.key.Public()) {
		t.Fatal("readmit of a remembered removal")
	}
}

func TestResolveTwoKeysForOneID(t *testing.T) {
	a, b := newMachine(t, "a", "p256"), newMachine(t, "b", "p256")
	f := newResFix(t, a)
	f.add(&Vouch{Member: b.member()}, a)
	b2 := newMachine(t, "b", "p256")
	b2.m.ID = b.m.ID
	f.add(&Vouch{Member: b2.member()}, a)
	st := f.resolve()
	wantStatus(t, st, map[*testMachine]Status{b: StatusUnknown})
	if _, ok := st.KeyOf(b.m.ID); ok {
		t.Fatal("key")
	}
	if !hasIgnored(st, "two signing keys vouched for machine "+b.m.ID) {
		t.Fatalf("%v", st.Ignored)
	}
}

func TestResolveMutualRemovalDeterministic(t *testing.T) {
	a, b := newMachine(t, "a", "p256"), newMachine(t, "b", "p256")
	f := newResFix(t, a, b)
	r1 := f.add(&Removal{Member: b.member()}, a)
	r2 := f.add(&Removal{Member: a.member()}, b)
	var results []string
	for i := 0; i < 5; i++ {
		st := f.resolve()
		sa, sb := st.StatusOf(a.m.ID), st.StatusOf(b.m.ID)
		if (sa == StatusRemoved) == (sb == StatusRemoved) {
			t.Fatalf("exactly one must be removed: a=%s b=%s", sa, sb)
		}
		results = append(results, string(sa)+string(sb))
		loser := b
		if f.hash(r2) < f.hash(r1) {
			loser = a
		}
		if st.StatusOf(loser.m.ID) != StatusRemoved {
			t.Fatal("lower record hash must win")
		}
		if !hasIgnored(st, "removal by removed machine "+loser.m.ID+" ignored") {
			t.Fatalf("%v", st.Ignored)
		}
	}
	for _, r := range results[1:] {
		if r != results[0] {
			t.Fatal("not deterministic")
		}
	}
}

func TestResolveSelfRemoval(t *testing.T) {
	a, b := newMachine(t, "a", "p256"), newMachine(t, "b", "p256")
	f := newResFix(t, a, b)
	f.add(&Removal{Member: b.member()}, b)
	wantStatus(t, f.resolve(), map[*testMachine]Status{a: StatusMember, b: StatusRemoved})
}

func TestResolveWrongVaultID(t *testing.T) {
	a := newMachine(t, "a", "p256")
	f := newResFix(t, a)
	other := sign.VaultID(newRoot(t).Public())
	_, err := ResolveFiles(f.files, other, nil)
	if !errors.Is(err, ErrVaultIDMismatch) || errors.Is(err, ErrUnverified) {
		t.Fatalf("got %v", err)
	}
	want := "signed vault: vault ID mismatch: this machine trusts " + sign.ShortVaultID(other) + ", the vault is " + sign.ShortVaultID(f.id)
	if err.Error() != want {
		t.Fatalf("got %q", err)
	}
	// A genesis whose content was changed fails its root signature.
	var g map[string]any
	json.Unmarshal(f.files[GenesisFile], &g)
	g["layout"] = "project"
	f.files[GenesisFile], _ = json.Marshal(g)
	if _, err := ResolveFiles(f.files, "", nil); err == nil || !strings.Contains(err.Error(), "signature does not verify") {
		t.Fatalf("got %v", err)
	}
}

func TestResolvePendingMember(t *testing.T) {
	a, b := newMachine(t, "a", "p256"), newMachine(t, "b", "p256")
	pend := b.member()
	pend.Signing = nil
	root := newRoot(t)
	data, id, err := BuildGenesis(Genesis{Layout: LayoutProject, Members: []Member{a.member(), pend}}, root)
	if err != nil {
		t.Fatal(err)
	}
	f := &resFix{t: t, id: id, files: map[string][]byte{GenesisFile: data}}
	wantStatus(t, f.resolve(), map[*testMachine]Status{a: StatusMember, b: StatusPending})
	// b's own vouch for someone is not accepted while pending.
	c := newMachine(t, "c", "p256")
	f.add(&Vouch{Member: c.member()}, b)
	st := f.resolve()
	wantStatus(t, st, map[*testMachine]Status{c: StatusUnknown})
	if !hasIgnored(st, "machine "+b.m.ID+" is pending") {
		t.Fatalf("%v", st.Ignored)
	}
	// A vouch with other fingerprints conflicts (fail closed).
	evil := newMachine(t, "evil", "p256")
	em := evil.member()
	em.MachineID = b.m.ID
	f2 := &resFix{t: t, id: id, files: map[string][]byte{GenesisFile: data}}
	f2.add(&Vouch{Member: em}, a)
	wantStatus(t, f2.resolve(), map[*testMachine]Status{b: StatusUnknown})
	// A vouch with the genesis fingerprints makes b a member; then c counts.
	f.add(&Vouch{Member: b.member()}, a)
	wantStatus(t, f.resolve(), map[*testMachine]Status{b: StatusMember, c: StatusMember})
}
