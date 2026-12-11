package vaultops

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/sign"
)

// Review 25.4 A2: an attacker with git write access copies a device's
// machine file, keeps its classical and pq keys (so the v1 machine code and
// the pinned fingerprints match) and puts in its own signing block. The v2
// machine code covers the signing key, so the code the member confirmed on
// the device does not match the planted file and nothing is vouched.
func plantSigning(t *testing.T, victim *sMach, vaultID string) ([]byte, *sign.PrivateKey) {
	t.Helper()
	c := *victim.m
	seed, _ := sign.GenerateSeed()
	si, err := members.NewSigningInfo(&c, seed)
	if err != nil {
		t.Fatal(err)
	}
	c.Signing = si
	k, _ := sign.NewKeyFromSeed(seed)
	raw, _ := members.MarshalMachine(&c)
	out, err := members.SignMachineFile(raw, c.ID, k, vaultID)
	if err != nil {
		t.Fatal(err)
	}
	return out, k
}

func TestPlantedSigningKeyPendingVouchRefused(t *testing.T) {
	f, id := optedIn(t)
	v := f.projects[0]
	// The device has no signing key yet: it shows its v1 code.
	shown, _ := MachineCode(f.b.m)
	planted, _ := plantSigning(t, f.b, id)
	os.WriteFile(filepath.Join(v.MachinesDir, f.b.m.ID+".json"), planted, 0o644)
	s := f.open(t, id, v)
	if _, err := s.PrepareVouch(f.b.m.ID, f.a.signer(), shown); !errors.Is(err, ErrApproval) {
		t.Fatalf("vouch of a planted signing key: %v", err)
	}
	// The device made its own key, the attacker replaced it: the device's
	// v2 code does not match either.
	f.b.newSigning(t)
	shown = approvedCode(t, f.b.m)
	planted, _ = plantSigning(t, f.b, id)
	os.WriteFile(filepath.Join(v.MachinesDir, f.b.m.ID+".json"), planted, 0o644)
	if _, err := f.open(t, id, v).PrepareVouch(f.b.m.ID, f.a.signer(), shown); !errors.Is(err, ErrApproval) {
		t.Fatalf("vouch of a replaced signing key: %v", err)
	}
	// The real file vouches.
	os.WriteFile(filepath.Join(v.MachinesDir, f.b.m.ID+".json"), f.b.machineFile(t, id), 0o644)
	w, err := f.open(t, id, v).PrepareVouch(f.b.m.ID, f.a.signer(), shown)
	if err != nil {
		t.Fatal(err)
	}
	apply(t, w)
	if f.open(t, id, v).State.StatusOf(f.b.m.ID) != members.StatusMember {
		t.Fatal("not a member")
	}
}

func TestPlantedSigningKeyFirstGrantRefused(t *testing.T) {
	f := newSignedFixture(t, "org")
	c := signedMachine(t, "mach-c", "p256")
	shown := approvedCode(t, c.m) // what the device shows
	planted, evilKey := plantSigning(t, c, f.id)
	f.write("machines/"+c.m.ID+".json", planted)
	s := f.open()
	if _, _, err := s.Grant("prod", c.m.ID, f.mk, f.a.signer(), shown); !errors.Is(err, ErrApproval) {
		t.Fatalf("grant vouched a planted signing key: %v", err)
	}
	if pub, ok := f.open().State.KeyOf(c.m.ID); ok && pub.Equal(evilKey.Public()) {
		t.Fatal("attacker key is a member")
	}
}
