package cli

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/model"
)

// rc2 item 25 D: removing the last machine that can open an environment is
// refused without --force; --force removes it (wraps gone, environment not
// rotated, no pending entry), and the other environments rotate as usual.

func rmForce(t *testing.T, noRotate bool, names ...string) (string, error) {
	t.Helper()
	return withStdin(t, "yes\n", func() error { return runMachineRmWith(names, noRotate, true) })
}

func TestMachineRmLastHolderNeedsForce(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	addRmMachine(t, f, "solo", "solo-env")
	before := snapshot(t, f.vaultPath)
	_, err := machineRm(t, false, "solo")
	if err == nil || !strings.Contains(err.Error(), "no machine holding the key of solo-env") || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("want refusal naming solo-env and --force: %v", err)
	}
	after := snapshot(t, f.vaultPath)
	if len(after) != len(before) {
		t.Fatalf("refusal changed the file set %d -> %d", len(before), len(after))
	}

	// --force, together with other-1 (default/prod are still held by self)
	out, err := rmForce(t, false, "solo", "other-1")
	if err != nil {
		t.Fatalf("rm --force: %v\n%s", err, out)
	}
	if !strings.Contains(out, "NO machine will be able to open solo-env") {
		t.Fatalf("missing --force warning:\n%s", out)
	}
	root := vault.GetVaultPaths(f.vaultPath, "")
	for _, id := range []string{"solo", "other-1"} {
		if vault.FileExists(root.GetMachineInfoPath(id)) {
			t.Fatalf("%s machine file kept", id)
		}
	}
	if vault.FileExists(f.paths.GetWrappedKeyPath("solo-env", "solo")) {
		t.Fatal("solo's wrap kept")
	}
	for _, env := range upgradeEnvs { // still rotated where self has access
		if bytes.Equal(selfKey(t, f, env), f.mk[env]) {
			t.Fatalf("%s not rotated", env)
		}
	}
	ki := keyInfoOf(t, f)
	if len(ki.RotationHistory) != 1 || strings.Contains(ki.RotationHistory[0], "solo-env") {
		t.Fatalf("solo-env must not be rotated: %+v", ki)
	}
}

// --force --no-rotate in a managed vault: the retired environment gets no
// rotation-pending entry (nobody could ever rotate it).
func TestMachineRmForceNoRotateNoPendingForRetiredEnv(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	if err := model.SavePolicy(policyDir(f), model.Policy{MinScheme: "v1"}); err != nil { // managed
		t.Fatal(err)
	}
	addRmMachine(t, f, "solo", "solo-env", "prod")
	out, err := rmForce(t, true, "solo")
	if err != nil {
		t.Fatalf("rm --force --no-rotate: %v\n%s", err, out)
	}
	pend, err := vault.CoreVault(f.paths).RotationPending()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := pend["solo-env"]; ok {
		t.Fatalf("pending entry for the retired env: %+v", pend)
	}
	if len(pend["prod"]) != 1 || pend["prod"][0].MachineID != "solo" {
		t.Fatalf("prod pending entry missing: %+v", pend)
	}
}

// A write failure inside the removal (staging keyinfo.json fails) leaves the
// vault exactly as it was: no half-removed machine.
func TestMachineRmWriteFailureChangesNothing(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	block := vault.CoreVault(f.paths).KeyInfoPath() + ".rotate.tmp"
	if err := os.MkdirAll(block, 0o755); err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, f.vaultPath)
	if _, err := machineRm(t, false, "other-1"); err == nil || !strings.Contains(err.Error(), "nothing changed") {
		t.Fatalf("want a write failure, got %v", err)
	}
	after := snapshot(t, f.vaultPath)
	if len(after) != len(before) {
		t.Fatalf("file set changed %d -> %d", len(before), len(after))
	}
	for p, b := range before {
		if after[p] != b {
			t.Fatalf("changed %s", p)
		}
	}
	_ = os.Remove(block)
	if !vault.FileExists(vault.GetVaultPaths(f.vaultPath, "").GetMachineInfoPath("other-1")) {
		t.Fatal("machine file removed")
	}
	if left, err := vault.CoreVault(f.paths).RotationLeftovers(); err != nil || len(left) != 0 {
		t.Fatalf("leftovers %v %v", left, err)
	}
}

// rc2 item 25 review 3: under policy hybrid, `machine rm --no-rotate` of the
// only machine with a hybrid wrap is refused even though v1 wraps remain
// (their holders can no longer open the environment); --force retires it.
func TestMachineRmNoRotateLastHybridHolderNeedsForce(t *testing.T) {
	f := newLocalUpgradeFixture(t) // self + other: v1 wraps in default and prod
	h := addTestMachine(t, f, "hyb-1")
	givePQ(t, f, h)
	if err := vault.CoreVault(f.paths).WrapFor(h.info, "prod", f.mk["prod"], f.self.ID); err != nil {
		t.Fatal(err)
	}
	setPolicy(t, f, "hybrid")
	before := snapshot(t, f.vaultPath)
	_, err := machineRm(t, true, "hyb-1")
	if err == nil || !strings.Contains(err.Error(), "no machine holding the key of prod") {
		t.Fatalf("want refusal for prod, got %v", err)
	}
	assertUnchanged(t, "refused rm", before, snapshot(t, f.vaultPath))
	if out, err := rmForce(t, true, "hyb-1"); err != nil {
		t.Fatalf("rm --force --no-rotate: %v\n%s", err, out)
	}
	if vault.FileExists(f.paths.GetWrappedKeyPath("prod", "hyb-1")) {
		t.Fatal("hyb-1 wrap kept")
	}
}
