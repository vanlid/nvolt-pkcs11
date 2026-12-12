package cli

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/link"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
)

func codeFor(t *testing.T, f *upgradeFixture, id string) string {
	t.Helper()
	c, err := vaultops.MachineCode(vaultMachine(t, f, id))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func withGrantFingerprint(t *testing.T, code string) {
	t.Helper()
	old := machineGrantFingerprint
	machineGrantFingerprint = code
	t.Cleanup(func() { machineGrantFingerprint = old })
}

// grant prints the machine code and asks whether the device shows it; a
// yes grants, the old "Are you sure" question is gone.
func TestGrantAsksForMachineCode(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	idle := addTestMachine(t, f, "idle-1")
	code := codeFor(t, f, idle.info.ID)
	out, err := withStdin(t, "y\n", func() error { return runMachineGrant(idle.info.ID, "prod", "") })
	if err != nil {
		t.Fatalf("grant: %v\n%s", err, out)
	}
	for _, want := range []string{"Machine code", code, "Does the device show this code?", "[y/N]"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if !vault.FileExists(f.paths.GetWrappedKeyPath("prod", idle.info.ID)) {
		t.Fatal("not granted")
	}
}

// --fingerprint: a match grants without any question (scripts); a mismatch
// or an invalid code refuses before anything is written.
func TestGrantFingerprintFlag(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	idle := addTestMachine(t, f, "idle-1")
	other := addTestMachine(t, f, "spare-1")
	before := snapshot(t, f.vaultPath)

	withGrantFingerprint(t, codeFor(t, f, other.info.ID))
	out, err := withStdin(t, "y\n", func() error { return runMachineGrant(idle.info.ID, "prod", "") })
	if err == nil || !strings.Contains(err.Error(), "does not match") || !strings.Contains(err.Error(), "nothing was granted") {
		t.Fatalf("mismatch: %v\n%s", err, out)
	}
	if strings.Contains(out, "[y/N]") {
		t.Fatalf("mismatch asked a question:\n%s", out)
	}
	assertUnchanged(t, "mismatched grant", before, snapshot(t, f.vaultPath))

	withGrantFingerprint(t, "not-a-code")
	if _, err := withStdin(t, "y\n", func() error { return runMachineGrant(idle.info.ID, "prod", "") }); err == nil ||
		!strings.Contains(err.Error(), "invalid machine code") {
		t.Fatalf("invalid code: %v", err)
	}
	assertUnchanged(t, "invalid code", before, snapshot(t, f.vaultPath))

	// match, typed loosely: no stdin at all is needed
	code := codeFor(t, f, idle.info.ID)
	withGrantFingerprint(t, strings.ToLower(strings.ReplaceAll(code, "-", " ")))
	out, err = withStdin(t, "", func() error { return runMachineGrant(idle.info.ID, "prod", "") })
	if err != nil || !strings.Contains(out, "matches") || strings.Contains(out, "[y/N]") {
		t.Fatalf("match: %v\n%s", err, out)
	}
	if !vault.FileExists(f.paths.GetWrappedKeyPath("prod", idle.info.ID)) {
		t.Fatal("not granted")
	}
}

// A record whose code changed after the device showed it (a planted pq key)
// is refused with --fingerprint, as the scan would be.
func TestGrantFingerprintCoversPQKey(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	idle := addTestMachine(t, f, "idle-1")
	givePQ(t, f, idle)
	shown := codeFor(t, f, idle.info.ID)
	givePQ(t, f, idle) // someone with push access replaces the pq key
	before := snapshot(t, f.vaultPath)
	withGrantFingerprint(t, shown)
	if _, err := withStdin(t, "", func() error { return runMachineGrant(idle.info.ID, "prod", "") }); err == nil {
		t.Fatal("grant accepted a record whose pq key changed")
	}
	assertUnchanged(t, "planted pq key", before, snapshot(t, f.vaultPath))
}

// No answer (EOF, as from a non-terminal stdin) or "n" refuses.
func TestGrantCodeQuestionDefaultsToNo(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	idle := addTestMachine(t, f, "idle-1")
	before := snapshot(t, f.vaultPath)
	for _, answer := range []string{"", "\n", "n\n", "no\n", "Y-ish\n"} {
		_, err := withStdin(t, answer, func() error { return runMachineGrant(idle.info.ID, "prod", "") })
		if !errors.Is(err, ErrAborted) {
			t.Fatalf("answer %q: %v", answer, err)
		}
	}
	assertUnchanged(t, "declined", before, snapshot(t, f.vaultPath))
}

// A machine whose record's keys do not decode has no code: grant refuses.
func TestGrantRefusesRecordWithoutCode(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	idle := addTestMachine(t, f, "idle-1")
	p := vault.GetVaultPaths(f.vaultPath, "").GetMachineInfoPath(idle.info.ID)
	b, _ := os.ReadFile(p)
	bad := strings.Replace(string(b), "MII", "XXX", 1)
	if err := os.WriteFile(p, []byte(bad), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := withStdin(t, "y\n", func() error { return runMachineGrant(idle.info.ID, "prod", "") }); err == nil {
		t.Fatal("granted a machine without a code")
	}
}

func TestMachineShow(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	code := codeFor(t, f, f.self.ID)
	out, err := captureStdout(func() error { return runMachineShow(os.Stdout, false, true) })
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{f.self.ID, "Machine code: " + code} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "█") || strings.Contains(out, "nvolt://") {
		t.Errorf("QR without --qr:\n%s", out)
	}

	out, err = captureStdout(func() error { return runMachineShow(os.Stdout, true, true) })
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := link.EncodeMachine(link.Machine{ID: f.self.ID, Code: code})
	for _, want := range []string{"█", payload, "Approve by scan", code} {
		if !strings.Contains(out, want) {
			t.Errorf("--qr output lacks %q:\n%s", want, out)
		}
	}
	for _, never := range []string{"BEGIN", f.self.PublicKey[30:60]} {
		if strings.Contains(out, never) {
			t.Errorf("output contains key material %q", never)
		}
	}
	// after an upgrade the code covers the pq key too and changes
	if o, err := upgrade(t, "software", false); err != nil {
		t.Fatalf("upgrade: %v\n%s", err, o)
	}
	code2 := codeFor(t, f, f.self.ID)
	out, _ = captureStdout(func() error { return runMachineShow(os.Stdout, false, true) })
	if code2 == code || !strings.Contains(out, code2) {
		t.Fatalf("after upgrade: %s vs %s\n%s", code2, code, out)
	}
}

// The vault's record differs from this machine's keys: show says so.
func TestMachineShowWarnsOnVaultMismatch(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	if o, err := upgrade(t, "software", false); err != nil {
		t.Fatalf("upgrade: %v\n%s", err, o)
	}
	tm := &testMachine{info: vaultMachine(t, f, f.self.ID)}
	givePQ(t, f, tm)
	out, err := captureStdout(func() error { return runMachineShow(os.Stdout, false, true) })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "does not match") {
		t.Fatalf("no mismatch warning:\n%s", out)
	}
}

func TestListingsShowMachineCodes(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	idle := addTestMachine(t, f, "idle-1")
	for name, run := range map[string]func() error{"machine list": runMachineList, "vault show": runVaultShow} {
		out, err := captureStdout(run)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, id := range []string{f.self.ID, f.other.ID, idle.info.ID} {
			if c := codeFor(t, f, id); !strings.Contains(out, c) {
				t.Errorf("%s lacks the code of %s (%s):\n%s", name, id, c, out)
			}
		}
	}
}
