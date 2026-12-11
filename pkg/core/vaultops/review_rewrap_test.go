package vaultops

import (
	"os"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/members"
)

// Review 25.4 A4: a removed machine's leftover wrap (a removal merged from
// another branch) does not make "Re-wrap" fail; the removed machine is not
// wrapped for again.
func TestRewrapExistingSkipsRemovedHolder(t *testing.T) {
	f := newSignedFixture(t, "org")
	c := addMemberWithWrap(t, f)
	f.addRecord(&members.Removal{Member: c.member()}, f.a)
	s := f.open()
	ws, err := s.RewrapExisting("prod", f.mk, f.a.signer())
	if err != nil {
		t.Fatalf("RewrapExisting refused because of a removed machine's leftover wrap: %v", err)
	}
	for _, w := range ws {
		if w.Path == s.wrapPath("prod", c.m.ID) {
			t.Fatal("re-wrapped for a removed machine")
		}
	}
	if _, err := os.Stat(s.wrapPath("prod", f.a.m.ID)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PrepareRotate("prod", f.mk, masterKey(t), f.a.signer()); err != nil {
		t.Errorf("rotate: %v", err)
	}
}
