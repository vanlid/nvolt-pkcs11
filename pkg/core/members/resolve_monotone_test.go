package members

import (
	"testing"
	"time"

	"github.com/iluxav/nvolt/pkg/core/signedfile"
)

// Review 25.4 A1/A5: membership is monotone. A key removed by a valid removal
// never again creates valid membership events, whatever the record hash order
// (the attacker can grind hashes by varying created_at).

// addBelow adds rec signed by `by` with created_at varied until its record
// hash sorts below (below=true) or above the hash of record `other`.
func (f *resFix) addOrdered(rec func(ts time.Time) any, by *testMachine, other string, below bool) string {
	f.t.Helper()
	for i := 0; i < 400; i++ {
		ts := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(i) * time.Second)
		n := f.add(rec(ts), by)
		if (f.hash(n) < f.hash(other)) == below {
			return n
		}
		delete(f.files, n)
	}
	f.t.Fatalf("could not build the record order (other %s = %s)", other, f.hash(other))
	return ""
}

// addMid adds rec signed by `by` with created_at varied until its record
// hash is in the middle of the range, so addOrdered can always place
// another record below or above it.
func (f *resFix) addMid(rec func(ts time.Time) any, by *testMachine) string {
	f.t.Helper()
	for i := 0; i < 400; i++ {
		ts := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(i) * time.Second)
		n := f.add(rec(ts), by)
		if c := f.hash(n)[len("sha256:")]; c >= '4' && c <= 'b' {
			return n
		}
		delete(f.files, n)
	}
	f.t.Fatal("could not build a mid-range record")
	return ""
}

func (f *resFix) keep(names ...string) []Kept {
	var out []Kept
	for _, n := range names {
		fh, _ := signedfile.FileHash(f.files[n])
		out = append(out, Kept{RecordPath(n), fh})
	}
	return out
}

func (f *resFix) resolveRemembering(names ...string) *State {
	f.t.Helper()
	st0 := f.resolve()
	mem := map[string]RememberedRemoval{}
	for _, n := range names {
		h := f.hash(n)
		rm := st0.Removals[h]
		if rm == nil {
			f.t.Fatalf("%s not accepted", n)
		}
		mem[h] = RememberedRemoval{MachineID: rm.Member.MachineID, SigningFP: rm.Member.SigningFP()}
	}
	return f.resolveWith(mem)
}

func (f *resFix) resolveWith(mem map[string]RememberedRemoval) *State {
	f.t.Helper()
	st, err := ResolveFiles(f.files, f.id, mem)
	if err != nil {
		f.t.Fatal(err)
	}
	return st
}

// The exact A1 attack: B's self-removal keeps B's own post-removal vouch.
func TestResolveSelfRemovalByRemovedKeyIgnored(t *testing.T) {
	for _, below := range []bool{true, false} {
		a, b, evil := newMachine(t, "a", "p256"), newMachine(t, "b", "p256"), newMachine(t, "evil", "p256")
		f := newResFix(t, a)
		f.add(&Vouch{Member: b.member()}, a)
		r1 := f.addMid(func(ts time.Time) any { return &Removal{Member: b.member(), CreatedAt: ts} }, a)
		vn := f.addOrdered(func(ts time.Time) any { return &Vouch{Member: evil.member(), CreatedAt: ts} }, b, r1, below)
		self := f.addOrdered(func(ts time.Time) any {
			return &Removal{Member: b.member(), Keep: f.keep(vn), CreatedAt: ts}
		}, b, r1, below)
		st := f.resolve()
		wantStatus(t, st, map[*testMachine]Status{a: StatusMember, b: StatusRemoved, evil: StatusUnknown})
		if _, ok := st.Accepted[RecordPath(self)]; ok {
			t.Fatalf("below=%v: self-removal by a removed key accepted", below)
		}
		if _, ok := st.Accepted[RecordPath(vn)]; ok {
			t.Fatalf("below=%v: vouch by a removed key accepted", below)
		}
		if got := st.Outstanding(b.m.ID); len(got) != 1 || got[0] != f.hash(r1) {
			t.Fatalf("outstanding %v", got)
		}
	}
}

// A vouch by the removed key that sorts before its removal, and a removal of
// the remover by the vouched machine: the vouched machine never becomes a
// member, and B stays removed.
func TestResolveRemovedKeyChainNeverMember(t *testing.T) {
	for _, below := range []bool{true, false} {
		a, b, evil := newMachine(t, "a", "p256"), newMachine(t, "b", "p256"), newMachine(t, "evil", "p256")
		f := newResFix(t, a)
		f.add(&Vouch{Member: b.member()}, a)
		r1 := f.addMid(func(ts time.Time) any { return &Removal{Member: b.member(), CreatedAt: ts} }, a)
		f.addOrdered(func(ts time.Time) any { return &Vouch{Member: evil.member(), CreatedAt: ts} }, b, r1, below)
		st := f.resolve()
		wantStatus(t, st, map[*testMachine]Status{a: StatusMember, b: StatusRemoved, evil: StatusUnknown})
		// evil (vouched only by removed B) removes A.
		f.addOrdered(func(ts time.Time) any { return &Removal{Member: a.member(), CreatedAt: ts} }, evil, r1, below)
		st = f.resolve()
		// A may be dropped on a fresh clone (both removals count, and then
		// A's vouch for B goes too); the attacker never becomes a member and
		// neither does B.
		wantNotMember(t, st, b, evil)
		// A machine that saw A's removal of B first keeps A.
		st = f.resolveRemembering(r1)
		wantStatus(t, st, map[*testMachine]Status{a: StatusMember, b: StatusRemoved, evil: StatusUnknown})
	}
}

// B, removed by A, removes A ("we removed each other on parallel branches"):
// both removals count on a fresh clone (no hash grinding can pick a winner),
// a machine that remembered A's removal of B first keeps A.
func TestResolveMutualRemovalBothCount(t *testing.T) {
	for _, below := range []bool{true, false} {
		a, b := newMachine(t, "a", "p256"), newMachine(t, "b", "p256")
		f := newResFix(t, a, b)
		r1 := f.addMid(func(ts time.Time) any { return &Removal{Member: b.member(), CreatedAt: ts} }, a)
		r2 := f.addOrdered(func(ts time.Time) any { return &Removal{Member: a.member(), CreatedAt: ts} }, b, r1, below)
		for i := 0; i < 3; i++ {
			st := f.resolve()
			wantStatus(t, st, map[*testMachine]Status{a: StatusRemoved, b: StatusRemoved})
			if st.Accepted[RecordPath(r1)] == "" || st.Accepted[RecordPath(r2)] == "" {
				t.Fatalf("both removals must count: %v %v", st.Accepted, st.Ignored)
			}
		}
		st := f.resolveRemembering(r1)
		wantStatus(t, st, map[*testMachine]Status{a: StatusMember, b: StatusRemoved})
		if !hasIgnored(st, "removal by removed machine "+b.m.ID+" ignored") {
			t.Fatalf("%v", st.Ignored)
		}
		// Both remembered (seen in one sync): both stay removed.
		mem := map[string]RememberedRemoval{
			f.hash(r1): {MachineID: b.m.ID, SigningFP: b.key.Public().Fingerprint()},
			f.hash(r2): {MachineID: a.m.ID, SigningFP: a.key.Public().Fingerprint()},
		}
		wantStatus(t, f.resolveWith(mem), map[*testMachine]Status{a: StatusRemoved, b: StatusRemoved})
	}
}

// Parallel removals of one machine by two members: both count, the removers
// stay members, the removed key's later records are refused by both.
func TestResolveParallelRemovals(t *testing.T) {
	a, b, c, d := newMachine(t, "a", "p256"), newMachine(t, "b", "p256"), newMachine(t, "c", "p256"), newMachine(t, "d", "p256")
	f := newResFix(t, a, c)
	f.add(&Vouch{Member: b.member()}, a)
	kept := f.add(&Vouch{Member: d.member()}, b)
	r1 := f.add(&Removal{Member: b.member(), Keep: f.keep(kept)}, a)
	r2 := f.add(&Removal{Member: b.member()}, c)
	st := f.resolve()
	wantStatus(t, st, map[*testMachine]Status{a: StatusMember, c: StatusMember, b: StatusRemoved, d: StatusMember})
	if got := st.Outstanding(b.m.ID); len(got) != 2 {
		t.Fatalf("outstanding %v", got)
	}
	// B counter-removes C (not its remover's chain for r1): ignored.
	rc := f.add(&Removal{Member: c.member()}, b)
	st = f.resolve()
	wantStatus(t, st, map[*testMachine]Status{a: StatusMember, c: StatusMember, b: StatusRemoved, d: StatusMember})
	if _, ok := st.Accepted[RecordPath(rc)]; ok {
		t.Fatal("removal by removed B accepted")
	}
	_ = r2
	// A readmit (by A, referencing both) brings B back with a new key.
	b2 := newMachine(t, "b", "p256")
	b2.m.ID = b.m.ID
	f.add(&Readmit{Member: b2.member(), Removal: f.hash(r1)}, a)
	f.add(&Readmit{Member: b2.member(), Removal: f.hash(r2)}, a)
	st = f.resolve()
	if k, ok := st.KeyOf(b.m.ID); !ok || !k.Equal(b2.key.Public()) {
		t.Fatalf("readmit: %s %v", st.StatusOf(b.m.ID), st.Ignored)
	}
	// B's old removal of C still does not count.
	wantStatus(t, st, map[*testMachine]Status{c: StatusMember})
}

// A removed key removing the member that vouched for its remover: B never
// comes back. On a fresh clone the removal counts as a counter-removal of the
// remover's chain (both count); a machine that saw A's removal of B keeps
// everyone else.
func TestResolveRemovedKeyAgainstRemoverAncestor(t *testing.T) {
	g, a, b := newMachine(t, "g", "p256"), newMachine(t, "a", "p256"), newMachine(t, "b", "p256")
	f := newResFix(t, g)
	f.add(&Vouch{Member: a.member()}, g)
	f.add(&Vouch{Member: b.member()}, g)
	r1 := f.addMid(func(ts time.Time) any { return &Removal{Member: b.member(), CreatedAt: ts} }, a)
	for _, below := range []bool{true, false} {
		n := f.addOrdered(func(ts time.Time) any { return &Removal{Member: g.member(), CreatedAt: ts} }, b, r1, below)
		wantNotMember(t, f.resolve(), b)
		wantStatus(t, f.resolveRemembering(r1), map[*testMachine]Status{g: StatusMember, a: StatusMember, b: StatusRemoved})
		delete(f.files, n)
	}
}

// A self-removal made in parallel with a member's removal: the member's
// removal counts, the self-removal's keep list is not used.
func TestResolveSelfRemovalParallelToRemoval(t *testing.T) {
	a, b, c := newMachine(t, "a", "p256"), newMachine(t, "b", "p256"), newMachine(t, "c", "p256")
	f := newResFix(t, a, b)
	vc := f.add(&Vouch{Member: c.member()}, b)
	f.add(&Removal{Member: b.member()}, a)
	f.add(&Removal{Member: b.member(), Keep: f.keep(vc)}, b)
	st := f.resolve()
	wantStatus(t, st, map[*testMachine]Status{a: StatusMember, b: StatusRemoved, c: StatusUnknown})
	// Alone, a self-removal (resigning) counts with its keep list.
	f2 := newResFix(t, a, b)
	vc2 := f2.add(&Vouch{Member: c.member()}, b)
	f2.add(&Removal{Member: b.member(), Keep: f2.keep(vc2)}, b)
	wantStatus(t, f2.resolve(), map[*testMachine]Status{a: StatusMember, b: StatusRemoved, c: StatusMember})
}

func wantNotMember(t *testing.T, st *State, ms ...*testMachine) {
	t.Helper()
	for _, m := range ms {
		if s := st.StatusOf(m.m.ID); s == StatusMember || s == StatusPending {
			t.Errorf("%s: status %s, must not be a member (ignored %v)", m.m.ID, s, st.Ignored)
		}
	}
}
