package vaultops

import (
	"errors"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/members"
)

// Review 25.4 A3: after a removal + revoke rotation K1->K2, an attacker
// with git write access restores the old (validly signed) keyinfo and wraps.
// Reading the older branch is accepted, but no writer may write under K1,
// which the removed machine still knows.
func TestRolledBackEnvKeyRefusedForWrites(t *testing.T) {
	f := newSignedFixture(t, "org")
	c := addMemberWithWrap(t, f)
	kiLP := f.lp("keyinfo/prod.json")
	oldKI := f.read(kiLP)
	oldWrapA := f.read(f.lp("wrapped_keys/prod/" + f.a.m.ID + ".json"))
	f.addRecord(&members.Removal{Member: c.member()}, f.a)
	s := f.open()
	k2 := masterKey(t)
	p, err := s.PrepareRevoke("prod", f.mk, k2, f.a.signer(), []string{c.m.ID})
	if err != nil {
		t.Fatal(err)
	}
	if err := ApplyRotations(p); err != nil {
		t.Fatal(err)
	}
	if _, err := f.open().EnvState("prod"); err != nil {
		t.Fatal(err)
	}
	f.write(kiLP, oldKI)
	f.write(f.lp("wrapped_keys/prod/"+f.a.m.ID+".json"), oldWrapA)
	s = f.open()
	mk, err := s.Unwrap("prod", f.a.m.ID, f.a.ck, f.a.pq)
	if err != nil {
		t.Fatalf("reading the older branch: %v", err)
	}
	if _, err := s.PutSecret("prod", "NEW_SECRET", "written-after-revoke", mk, f.a.signer()); !errors.Is(err, ErrEnvBehind) {
		t.Fatalf("put under the rolled-back key: %v", err)
	}
	if _, _, err := s.Grant("prod", f.b.m.ID, mk, f.a.signer()); !errors.Is(err, ErrEnvBehind) {
		t.Fatalf("grant under the rolled-back key: %v", err)
	}
	if _, err := s.RewrapExisting("prod", mk, f.a.signer()); !errors.Is(err, ErrEnvBehind) {
		t.Fatalf("rewrap under the rolled-back key: %v", err)
	}
	if _, err := s.PrepareRotate("prod", mk, masterKey(t), f.a.signer()); !errors.Is(err, ErrEnvBehind) {
		t.Fatalf("rotate from the rolled-back key: %v", err)
	}
	if _, err := s.PendingWrite("prod", mk, f.a.signer(), nil); !errors.Is(err, ErrEnvBehind) {
		t.Fatalf("pending write under the rolled-back key: %v", err)
	}
	// Reading stays possible (spec 3a: older branches are readable).
	if _, err := s.EnvState("prod"); err != nil {
		t.Fatal(err)
	}
}
