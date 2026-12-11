package vaultops

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/sign"
)

func TestRemovalKeepListValidatesOldFiles(t *testing.T) {
	for _, layout := range layouts() {
		t.Run(layout, func(t *testing.T) {
			f := newSignedFixture(t, layout)
			c := signedMachine(t, "mach-c", "p256")
			f.write("machines/"+c.m.ID+".json", c.machineFile(t, f.id))
			// B grants C (B signs C's vouch and wrap) and writes a secret.
			ws, _, err := f.open().Grant("prod", c.m.ID, f.mk, f.b.signer(), approvedCode(t, c.m))
			if err != nil {
				t.Fatal(err)
			}
			apply(t, ws...)
			w, err := f.open().PutSecret("prod", "B_KEY", "from-b", f.mk, f.b.signer())
			if err != nil {
				t.Fatal(err)
			}
			apply(t, w)
			// A removes B.
			s := f.open()
			rw, err := s.PrepareRemoval(f.b.m.ID, f.a.signer())
			if err != nil {
				t.Fatal(err)
			}
			var rm members.Removal
			raw := rw.Data
			json.Unmarshal(raw, &rm)
			if len(rm.Access) != 1 || rm.Access[0] != s.Label("prod") || len(rm.Keep) != 3 {
				t.Fatalf("access %v keep %v", rm.Access, rm.Keep)
			}
			apply(t, rw)
			s = f.open()
			if s.State.StatusOf(f.b.m.ID) != members.StatusRemoved || s.State.StatusOf(c.m.ID) != members.StatusMember {
				t.Fatal("status")
			}
			if v, err := s.RevealSecret("prod", "B_KEY", f.mk); err != nil || v != "from-b" {
				t.Fatal(v, err)
			}
			if mk, err := s.Unwrap("prod", c.m.ID, c.ck, c.pq); err != nil || !bytes.Equal(mk, f.mk) {
				t.Fatal(err)
			}
			// Anything B signs afterwards is refused.
			if _, err := s.PutSecret("prod", "LATE", "x", f.mk, f.b.signer()); err == nil {
				t.Fatal("removed machine wrote")
			}
			raw, _ = SealSecretV3(f.mk, f.v.Project, "prod", "LATE", "x")
			ek, _ := sign.EnvKeyFromMaster(f.mk)
			lp := f.lp("secrets/prod/LATE.enc.json")
			late, _ := s.signFile(raw, lp, f.b.signer(), ek)
			f.write(lp, late)
			_, err = f.open().RevealSecret("prod", "LATE", f.mk)
			want := "signed vault: " + lp + ": signer " + f.b.m.ID + " was removed (removal " + members.H12(s.State.Machines[f.b.m.ID].Removed[0]) + ") and this file is not listed in that removal"
			if err == nil || err.Error() != want {
				t.Fatalf("got %v\nwant %s", err, want)
			}
		})
	}
}

func TestRemovalByAnyMember(t *testing.T) {
	f := newSignedFixture(t, "org")
	// B (vouched, not in genesis) removes A (genesis).
	w, err := f.open().PrepareRemoval(f.a.m.ID, f.b.signer())
	if err != nil {
		t.Fatal(err)
	}
	apply(t, w)
	s := f.open()
	if s.State.StatusOf(f.a.m.ID) != members.StatusRemoved {
		t.Fatal("A not removed")
	}
	// The last member cannot remove itself.
	if _, err := s.PrepareRemoval(f.b.m.ID, f.b.signer()); err == nil || !strings.Contains(err.Error(), "last member") {
		t.Fatalf("got %v", err)
	}
	// With another member left, a member may remove itself.
	g := newSignedFixture(t, "project")
	w, err = g.open().PrepareRemoval(g.b.m.ID, g.b.signer())
	if err != nil {
		t.Fatal(err)
	}
	apply(t, w)
	if g.open().State.StatusOf(g.b.m.ID) != members.StatusRemoved {
		t.Fatal("self removal")
	}
}

func TestReadmitAfterPQLoss(t *testing.T) {
	f := newSignedFixture(t, "org")
	w, err := f.open().PrepareRemoval(f.b.m.ID, f.a.signer())
	if err != nil {
		t.Fatal(err)
	}
	apply(t, w)
	if err := f.open().Commit(f.t.TempDir() + "/trust.json"); err != nil {
		t.Fatal(err)
	}
	// B lost its pq seed: same classical key and ID, new pq key, new signing seed.
	addPQ(t, f.b.fixture)
	f.b.newSigning(t)
	f.write("machines/"+f.b.m.ID+".json", f.b.machineFile(t, f.id))
	if _, _, err := f.open().Grant("prod", f.b.m.ID, f.mk, f.a.signer()); err == nil || !strings.Contains(err.Error(), "re-admit it") {
		t.Fatalf("got %v", err)
	}
	s := f.open()
	removal := s.State.Outstanding(f.b.m.ID)[0]
	ws, err := s.PrepareReadmit(f.b.m, f.a.signer(), approvedCode(t, f.b.m))
	if err != nil || len(ws) != 1 {
		t.Fatal(ws, err)
	}
	var ra members.Readmit
	json.Unmarshal(ws[0].Data, &ra)
	if ra.Removal != removal {
		t.Fatal("readmit does not reference the removal")
	}
	apply(t, ws...)
	s = f.open()
	if s.State.StatusOf(f.b.m.ID) != members.StatusMember {
		t.Fatal("not readmitted")
	}
	if f.tr.Machines[f.b.m.ID].SigningFP != f.b.key.Public().Fingerprint() {
		t.Fatal("trust did not accept the readmitted key")
	}
	gws, _, err := s.Grant("prod", f.b.m.ID, f.mk, f.a.signer())
	if err != nil {
		t.Fatal(err)
	}
	apply(t, gws...)
	if mk, err := f.open().Unwrap("prod", f.b.m.ID, f.b.ck, f.b.pq); err != nil || !bytes.Equal(mk, f.mk) {
		t.Fatal(err)
	}
}

func TestReadmitWithoutRemovalRefused(t *testing.T) {
	f := newSignedFixture(t, "project")
	_, err := f.open().PrepareReadmit(f.b.m, f.a.signer(), approvedCode(t, f.b.m))
	if err == nil || err.Error() != "signed vault: machine "+f.b.m.ID+" was not removed: grant it normally" {
		t.Fatalf("got %v", err)
	}
}

func TestReplayedOldVouchAfterRemovalRefused(t *testing.T) {
	f := newSignedFixture(t, "org")
	var vouch string
	for lp := range f.open().State.Accepted {
		if strings.Contains(lp, "vouch-"+f.b.m.ID) {
			vouch = lp
		}
	}
	old := f.read(vouch)
	w, _ := f.open().PrepareRemoval(f.b.m.ID, f.a.signer())
	apply(t, w)
	f.write(members.Dir+"/vouch-"+f.b.m.ID+"-ffffffffffffffff.json", old)
	s := f.open()
	if s.State.StatusOf(f.b.m.ID) != members.StatusRemoved {
		t.Fatal("replay restored B")
	}
	if _, _, err := s.Grant("prod", f.b.m.ID, f.mk, f.a.signer()); err == nil {
		t.Fatal("granted to removed")
	}
	// A vouch for B's removed key by a member does not bring it back either.
	if _, err := s.PrepareVouch(f.b.m.ID, f.a.signer(), approvedCode(t, f.b.m)); err == nil {
		t.Fatal("vouch for removed")
	}
	if !errors.Is(s.VerifyFile(f.abs(members.Dir+"/vouch-"+f.b.m.ID+"-ffffffffffffffff.json")), ErrUnverified) {
		t.Fatal("replayed file verified")
	}
}
