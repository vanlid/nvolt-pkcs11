package cli

import (
	"os"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/keyprovider"
	"github.com/iluxav/nvolt/internal/vault"
)

func TestUpgradeSignedKeepsSigningKey(t *testing.T) {
	forBoth(t, func(t *testing.T, org bool) {
		f := newSignedFixture(t, org)
		f.seedEnv("prod", map[string]string{"A": "1"})
		f.memberOther("prod")
		oldPQ := f.laptop.mi.PQ.Fingerprint
		signing := f.laptop.mi.Signing.Fingerprint
		if out, err := upgrade(t, "auto", true); err != nil {
			t.Fatalf("upgrade --force: %v\n%s", err, out)
		}
		f.laptop.reload(t)
		if f.laptop.mi.PQ.Fingerprint == oldPQ {
			t.Fatal("no new pq key")
		}
		if f.laptop.mi.Signing == nil || f.laptop.mi.Signing.Fingerprint != signing {
			t.Fatal("signing key changed")
		}
		vm, err := findVaultMachine(vaultPathsRoot(f), f.laptop.mi.ID)
		if err != nil || vm.PQ.Fingerprint != f.laptop.mi.PQ.Fingerprint || vm.Signing.Fingerprint != signing {
			t.Fatalf("vault machine file: %+v %v", vm, err)
		}
		f.assertClean()
		if out, err := f.pullOut("prod"); err != nil || !strings.Contains(out, "A='1'") {
			t.Fatalf("laptop pull with its new key: %v\n%s", err, out)
		}
		// the other machine accepts the new pq key (signed by the same key)
		f.as(f.other)
		if out, err := f.pullOut("prod"); err != nil {
			t.Fatalf("other pull: %v\n%s", err, out)
		}
		if k := f.trustStore().Machines[f.laptop.mi.ID]; k.PQFP != f.laptop.mi.PQ.Fingerprint || k.SigningFP != signing {
			t.Fatalf("other's trust store: %+v", k)
		}
		if out, err := rotate(t, "", "prod", false); err != nil { // wraps for laptop's new key
			t.Fatalf("other rotates: %v\n%s", err, out)
		}
		f.as(f.laptop)
		f.gitPull()
		if out, err := f.pullOut("prod"); err != nil || !strings.Contains(out, "A='1'") {
			t.Fatalf("laptop after other's rotation: %v\n%s", err, out)
		}
	})
}

func TestUpgradeForceLostSeedSignedVault(t *testing.T) {
	f := newSignedFixture(t, false)
	f.seedEnv("prod", map[string]string{"A": "1"})
	sp, _ := keyprovider.SealedPath(f.laptop.mi.ID)
	if err := os.Remove(sp); err != nil {
		t.Fatal(err)
	}
	mfile := f.abs("machines/" + f.laptop.mi.ID + ".json")
	before, _ := os.ReadFile(mfile)
	out, err := upgrade(t, "auto", true)
	if err != nil {
		t.Fatalf("upgrade --force: %v\n%s", err, out)
	}
	id := f.laptop.mi.ID
	want := "this machine's signing key cannot be recovered: ask a member to remove and re-admit " + id +
		" (pqvolt machine rm " + id + ", then pqvolt machine grant " + id + " --readmit)"
	if !strings.Contains(out, want) {
		t.Fatalf("output lacks %q:\n%s", want, out)
	}
	if after, _ := os.ReadFile(mfile); string(after) != string(before) {
		t.Fatal("machine file of the signed vault changed")
	}
}

func vaultPathsRoot(f *signedFixture) *vault.Paths { return vault.GetVaultPaths(f.vaultPath(), "") }
