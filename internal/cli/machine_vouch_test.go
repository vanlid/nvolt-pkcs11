package cli

import (
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
)

func TestMachineVouchNonMember(t *testing.T) {
	forBoth(t, func(t *testing.T, org bool) {
		f := newSignedFixture(t, org)
		f.joinOther()
		// Review 25.4 B-M2: piped answers never vouch.
		if _, err := withStdin(t, "y\ny\n", func() error { return runMachineVouch(f.other.mi.ID, false) }); err == nil ||
			!strings.Contains(err.Error(), "--fingerprint") {
			t.Fatalf("piped vouch: %v", err)
		}
		stdinIsTerminalForTest(t, true)
		out, err := withStdin(t, "y\ny\n", func() error { return runMachineVouch(f.other.mi.ID, false) })
		stdinIsTerminalForTest(t, false)
		if err != nil {
			t.Fatalf("vouch: %v\n%s", err, out)
		}
		code, _ := vaultops.ApprovalCode(f.other.mi, true)
		if !strings.Contains(out, "Vouch for "+f.other.mi.ID+"? [y/N]: ") || !strings.Contains(out, f.other.mi.Signing.Fingerprint) ||
			!strings.Contains(out, "Does "+f.other.mi.ID+" show the machine code "+code+"?") {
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
