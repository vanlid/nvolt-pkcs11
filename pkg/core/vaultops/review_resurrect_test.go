package vaultops

import (
	"testing"

	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/signedfile"
)

// Review 25.4 A1: B is removed by A. B's (stolen) key then signs a vouch for
// an attacker machine and a "self-removal" of B whose keep list names that
// vouch. The self-removal must not count (B was already removed), so the
// vouch stays invalid and the attacker machine never becomes a member.
func TestRemovedKeyCannotResurrectViaSelfRemovalKeepList(t *testing.T) {
	f := newSignedFixture(t, "org")
	f.addRecord(&members.Removal{Member: f.b.member()}, f.a)
	s := f.open()
	if s.State.StatusOf(f.b.m.ID) != members.StatusRemoved {
		t.Fatal("B not removed")
	}
	evil := signedMachine(t, "evil-mach", "p256")
	f.write("machines/"+evil.m.ID+".json", evil.machineFile(t, f.id))
	vName := f.addRecord(&members.Vouch{Member: evil.member()}, f.b) // signed by removed B
	vFH, _ := signedfile.FileHash(f.read(members.RecordPath(vName)))
	f.addRecord(&members.Removal{Member: f.b.member(), Keep: []members.Kept{{Path: members.RecordPath(vName), Hash: vFH}}}, f.b)
	s = f.open()
	if got := s.State.StatusOf(evil.m.ID); got == members.StatusMember {
		t.Fatalf("removed machine %s made %s a member (ignored %v)", f.b.m.ID, evil.m.ID, s.State.Ignored)
	}
	if got := s.State.StatusOf(f.b.m.ID); got != members.StatusRemoved {
		t.Fatalf("B: %s", got)
	}
	if got := s.State.StatusOf(f.a.m.ID); got != members.StatusMember {
		t.Fatalf("A: %s", got)
	}
	if _, err := s.PrepareRemoval(f.a.m.ID, evil.signer()); err == nil {
		t.Fatal("attacker machine may remove A")
	}
}
