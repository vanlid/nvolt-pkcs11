package cli

import (
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/members"
)

func TestMachineVouchNonMember(t *testing.T) {
	forBoth(t, func(t *testing.T, org bool) {
		f := newSignedFixture(t, org)
		f.joinOther()
		out, err := withStdin(t, "y\n", func() error { return runMachineVouch(f.other.mi.ID, false) })
		if err != nil {
			t.Fatalf("vouch: %v\n%s", err, out)
		}
		if !strings.Contains(out, "Vouch for "+f.other.mi.ID+"? [y/N]: ") || !strings.Contains(out, f.other.mi.Signing.Fingerprint) {
			t.Fatalf("output:\n%s", out)
		}
		if st := f.open().State.StatusOf(f.other.mi.ID); st != members.StatusMember {
			t.Fatalf("status %s", st)
		}
		if org && gitRun(t, f.bare, "log", "-1", "--format=%s") != "Vouch for "+f.other.mi.ID {
			t.Fatal("vouch not committed")
		}
		f.assertClean()
	})
}

func TestMachineVouchMemberRefused(t *testing.T) {
	f := newSignedFixture(t, false)
	_, err := captureStdout(func() error { return runMachineVouch(f.laptop.mi.ID, true) })
	if err == nil || err.Error() != "vouch refused: "+f.laptop.mi.ID+" is already a member" {
		t.Fatalf("got %v", err)
	}
}

func TestMachineVouchUnsignedVault(t *testing.T) {
	newLocalUpgradeFixture(t)
	_, err := captureStdout(func() error { return runMachineVouch("other-1", true) })
	if err == nil || err.Error() != "vault is not signed: nothing to vouch" {
		t.Fatalf("got %v", err)
	}
}

func TestMachineAddRefusedInSignedVault(t *testing.T) {
	f := newSignedFixture(t, false)
	before := snapshot(t, f.root())
	_, err := captureStdout(func() error { return runMachineAdd("ci", machineAddSource{}) })
	want := "machine add cannot register machines in a signed vault (they have no post-quantum or signing key): run 'pqvolt join' on that machine instead"
	if err == nil || err.Error() != want {
		t.Fatalf("got %v", err)
	}
	assertUnchanged(t, "machine add", before, snapshot(t, f.root()))
}

func TestMachineListStatus(t *testing.T) {
	f := newSignedFixture(t, false)
	f.joinOther()
	out, err := captureStdout(runMachineList)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"member", "not a member"} {
		if !strings.Contains(out, want) {
			t.Fatalf("list lacks %q:\n%s", want, out)
		}
	}
}
