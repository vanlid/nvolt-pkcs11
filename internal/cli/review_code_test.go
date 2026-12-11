package cli

import (
	"os"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
)

// Review 25.4 A2 / B-H1 / B-M2: in a signed vault the machine code covers
// the signing key, and a vouch needs --fingerprint or a terminal.

// plantSigning replaces id's machine file in the vault with one that keeps
// its keys but carries another signing key (git write access only).
func plantSigning(t *testing.T, f *signedFixture, h *sHome) {
	t.Helper()
	m := *h.mi
	seed, _ := sign.GenerateSeed()
	si, err := members.NewSigningInfo(&m, seed)
	if err != nil {
		t.Fatal(err)
	}
	m.Signing = si
	k, _ := sign.NewKeyFromSeed(seed)
	raw, _ := members.MarshalMachine(&m)
	data, err := members.SignMachineFile(raw, m.ID, k, f.vaultID)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.abs("machines/"+m.ID+".json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestGrantSignedYesNeedsFingerprint(t *testing.T) {
	f := newSignedFixture(t, false)
	f.seedEnv("prod", map[string]string{"API_KEY": "s3cret"})
	f.joinOther()
	before := snapshot(t, f.root())
	for _, yes := range []bool{true, false} {
		_, err := withStdin(t, "y\ny\ny\n", func() error { return runMachineGrantWith(f.other.mi.ID, "prod", "", yes, false) })
		if err == nil || !strings.Contains(err.Error(), "--fingerprint") {
			t.Fatalf("yes=%v: vouch without a device check: %v", yes, err)
		}
	}
	assertUnchanged(t, "refused vouch", before, snapshot(t, f.root()))
	if st := f.open().State.StatusOf(f.other.mi.ID); st == members.StatusMember {
		t.Fatal("vouched")
	}
}

func TestGrantSignedRefusesPlantedSigningKey(t *testing.T) {
	f := newSignedFixture(t, false)
	f.seedEnv("prod", map[string]string{"API_KEY": "s3cret"})
	f.joinOther()
	shown, err := vaultops.ApprovalCode(f.other.mi, true) // what `machine show` prints on the device
	if err != nil {
		t.Fatal(err)
	}
	plantSigning(t, f, f.other)
	before := snapshot(t, f.root())
	withGrantFingerprint(t, shown)
	if _, err := f.grant("", f.other.mi.ID, "prod", true, false); err == nil || !strings.Contains(err.Error(), "does not match --fingerprint") {
		t.Fatalf("grant of a planted signing key: %v", err)
	}
	assertUnchanged(t, "refused grant", before, snapshot(t, f.root()))
	machineVouchFingerprint = shown
	defer func() { machineVouchFingerprint = "" }()
	if _, err := withStdin(t, "", func() error { return runMachineVouch(f.other.mi.ID, true) }); err == nil {
		t.Fatal("vouch of a planted signing key")
	}
	assertUnchanged(t, "refused vouch", before, snapshot(t, f.root()))
}

// machine show on a member of a signed vault prints the v2 code (the one the
// vault's listings show) and warns when the vault's record carries another
// signing key.
func TestMachineShowSignedV2(t *testing.T) {
	f := newSignedFixture(t, false)
	f.joinOther()
	f.as(f.other)
	code, _ := vaultops.ApprovalCode(f.other.mi, true)
	v1, _ := vaultops.MachineCode(f.other.mi)
	out, err := captureStdout(func() error { return runMachineShow(os.Stdout, false, true) })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "Machine code: "+code) || strings.Contains(out, "Machine code: "+v1) || strings.Contains(out, "WARNING") {
		t.Fatalf("machine show:\n%s", out)
	}
	f.as(f.laptop)
	list, err := captureStdout(runMachineList)
	if err != nil || !strings.Contains(list, code) {
		t.Fatalf("machine list lacks the v2 code %s: %v\n%s", code, err, list)
	}
	plantSigning(t, f, f.other)
	f.as(f.other)
	out, _ = captureStdout(func() error { return runMachineShow(os.Stdout, false, true) })
	if !strings.Contains(out, "publishes a signing key") || !strings.Contains(out, "does not match") {
		t.Fatalf("no warning for a planted signing key:\n%s", out)
	}
}
