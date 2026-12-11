package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	nvcrypto "github.com/iluxav/nvolt/internal/crypto"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
	"github.com/iluxav/nvolt/pkg/types"
)

func TestGrantSignedVouchesNewMachine(t *testing.T) {
	forBoth(t, func(t *testing.T, org bool) {
		f := newSignedFixture(t, org)
		f.seedEnv("prod", map[string]string{"API_KEY": "s3cret"})
		f.joinOther()
		recsBefore, _ := os.ReadDir(f.abs(members.Dir))
		out, err := f.grant("y\ny\n", f.other.mi.ID, "prod", false, false)
		if err != nil {
			t.Fatalf("grant: %v\n%s", err, out)
		}
		for _, want := range []string{"Vouch for " + f.other.mi.ID + " and grant it " + f.plp("prod") + "? [y/N]: ",
			f.other.mi.Signing.Fingerprint, f.other.mi.Fingerprint, f.other.mi.PQ.Fingerprint, "Access granted"} {
			if !strings.Contains(out, want) {
				t.Fatalf("output lacks %q:\n%s", want, out)
			}
		}
		recs, _ := os.ReadDir(f.abs(members.Dir))
		if len(recs) != len(recsBefore)+1 {
			t.Fatalf("no vouch record written: %d -> %d", len(recsBefore), len(recs))
		}
		if st := f.open().State.StatusOf(f.other.mi.ID); st != members.StatusMember {
			t.Fatalf("other is %s after the grant", st)
		}
		f.assertClean()
		f.as(f.other)
		out, err = f.pullOut("prod")
		if err != nil || !strings.Contains(out, "API_KEY='s3cret'") {
			t.Fatalf("other cannot pull: %v\n%s", err, out)
		}
	})
}

func TestGrantSignedNoRefused(t *testing.T) {
	f := newSignedFixture(t, false)
	f.seedEnv("prod", map[string]string{"API_KEY": "s3cret"})
	f.joinOther()
	before := snapshot(t, f.root())
	_, err := f.grant("n\n", f.other.mi.ID, "prod", false, false)
	if !errors.Is(err, ErrAborted) {
		t.Fatalf("want ErrAborted, got %v", err)
	}
	assertUnchanged(t, "declined grant", before, snapshot(t, f.root()))
}

func TestGrantRefusesSwappedMachineKey(t *testing.T) {
	f := newSignedFixture(t, false)
	f.seedEnv("prod", map[string]string{"API_KEY": "s3cret"})
	f.joinOther()
	// someone with write access swaps other's public key for their own
	priv, _ := nvcrypto.GenerateRSAKeypair()
	pub, _ := nvcrypto.EncodePublicKeyPEM(&priv.PublicKey)
	p := f.abs("machines/" + f.other.mi.ID + ".json")
	var m map[string]any
	readJSON(t, p, &m)
	m["public_key"] = string(pub)
	writeJSONFile(t, p, m)
	before := snapshot(t, f.root())
	if _, err := f.grant("y\ny\n", f.other.mi.ID, "prod", true, false); err == nil {
		t.Fatal("grant to a swapped machine key must fail")
	}
	assertUnchanged(t, "refused grant", before, snapshot(t, f.root()))
	if vault.FileExists(f.abs("wrapped_keys/prod/" + f.other.mi.ID + ".json")) {
		t.Fatal("wrap written for a swapped key")
	}
}

func TestGrantReadmitFlow(t *testing.T) {
	f := newSignedFixture(t, false)
	f.seedEnv("prod", map[string]string{"API_KEY": "s3cret"})
	f.memberOther("prod")
	w, err := f.open().PrepareRemoval(f.other.mi.ID, homeSigner(t, f.laptop))
	if err != nil {
		t.Fatal(err)
	}
	f.apply("remove other", w)
	_ = os.Remove(f.abs("wrapped_keys/prod/" + f.other.mi.ID + ".json"))
	_, err = f.grant("n\n", f.other.mi.ID, "prod", false, false)
	if err == nil || !strings.Contains(err.Error(), "was removed") {
		t.Fatalf("plain grant of a removed machine: %v", err)
	}
	out, err := f.grant("", f.other.mi.ID, "prod", true, true)
	if err != nil {
		t.Fatalf("grant --readmit --yes: %v\n%s", err, out)
	}
	if !strings.Contains(out, "Re-admitted "+f.other.mi.ID) {
		t.Fatalf("output:\n%s", out)
	}
	if st := f.open().State.StatusOf(f.other.mi.ID); st != members.StatusMember {
		t.Fatalf("status after readmit %s", st)
	}
	if !vault.FileExists(f.abs("wrapped_keys/prod/" + f.other.mi.ID + ".json")) {
		t.Fatal("no wrap after readmit")
	}
	f.assertNoUnverified()
}

func TestSyncAutoGrantSkipsNonMembers(t *testing.T) {
	forBoth(t, func(t *testing.T, org bool) {
		f := newSignedFixture(t, org)
		f.seedEnv("prod", map[string]string{"API_KEY": "s3cret"})
		f.joinOther()
		out, err := captureStdout(func() error { return runSync(false, "prod", true) })
		if err != nil {
			t.Fatalf("sync --auto-grant: %v\n%s", err, out)
		}
		if vault.FileExists(f.abs(f.plp("wrapped_keys/prod/" + f.other.mi.ID + ".json"))) {
			t.Fatal("auto-grant wrapped for a non-member")
		}
		if want := "not a member: grant it with 'pqvolt machine grant " + f.other.mi.ID + "'"; !strings.Contains(out, want) {
			t.Fatalf("output lacks %q:\n%s", want, out)
		}
		if st := f.open().State.StatusOf(f.other.mi.ID); st == members.StatusMember {
			t.Fatal("sync vouched for a machine")
		}
		f.assertClean()
	})
}

func TestLegacyWrapHelpersRefuseSigned(t *testing.T) {
	f := newSignedFixture(t, false)
	mk := f.seedEnv("prod", map[string]string{"API_KEY": "s3cret"})
	paths := vault.GetVaultPaths(f.vaultPath(), "")
	before := snapshot(t, f.root())
	if err := vault.WrapMasterKeyForMachines(paths, "prod", mk, f.laptop.mi.ID, true); err == nil {
		t.Error("WrapMasterKeyForMachines wrote into a signed vault")
	}
	if err := vault.WrapMasterKeyForExistingMachines(paths, "prod", mk, f.laptop.mi.ID); err == nil {
		t.Error("WrapMasterKeyForExistingMachines wrote into a signed vault")
	}
	if _, err := vault.GrantMachineAccess(paths, "prod", f.laptop.mi.ID, mk, f.laptop.mi.ID); err == nil {
		t.Error("GrantMachineAccess wrote into a signed vault")
	}
	enc, _ := vault.EncryptSecret(mk, "x")
	if err := vault.SaveEncryptedSecret(paths, "prod", "X", enc); err == nil {
		t.Error("SaveEncryptedSecret wrote into a signed vault")
	}
	if err := vault.AddMachineToVault(paths, &types.MachineInfo{ID: "x-1234567"}); err == nil {
		t.Error("AddMachineToVault wrote into a signed vault")
	}
	assertUnchanged(t, "legacy helpers", before, snapshot(t, f.root()))
}

func TestGrantUnsignedUnchanged(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	m := addTestMachine(t, f, "new-1")
	out, err := withStdin(t, "y\n", func() error { return runMachineGrant(m.info.ID, "prod", "") })
	if err != nil {
		t.Fatalf("grant: %v\n%s", err, out)
	}
	if strings.Contains(out, "Vouch") {
		t.Fatalf("unsigned grant asked to vouch:\n%s", out)
	}
	if v := wrapVersionOf(t, f.paths.GetWrappedKeyPath("prod", m.info.ID)); v != 0 {
		t.Fatalf("unsigned grant wrote version %d", v)
	}
	hp, _ := vault.GetHomePaths()
	if _, err := os.Stat(filepath.Join(hp.Root, "trust")); !os.IsNotExist(err) {
		t.Fatal("trust store written for an unsigned vault")
	}
}

// --fingerprint (machine code, 25.3) also binds a signed grant: a code that
// is not the record's grants and vouches nothing; the right one goes on to
// the vouch. The vouch prompt shows the machine code too.
func TestGrantSignedFingerprint(t *testing.T) {
	f := newSignedFixture(t, false)
	f.seedEnv("prod", map[string]string{"API_KEY": "s3cret"})
	f.joinOther()
	// Review 25.4 A2: in a signed vault the code is the v2 code.
	code, err := vaultops.ApprovalCode(f.other.mi, true)
	if err != nil {
		t.Fatal(err)
	}
	if v1, _ := vaultops.MachineCode(f.other.mi); v1 == code {
		t.Fatal("v2 code equals v1")
	}
	wrong, err := vaultops.ApprovalCode(f.laptop.mi, true)
	if err != nil || wrong == code {
		t.Fatalf("laptop code %q, %v", wrong, err)
	}
	before := snapshot(t, f.root())
	withGrantFingerprint(t, wrong)
	if _, err := f.grant("y\n", f.other.mi.ID, "prod", true, false); err == nil || !strings.Contains(err.Error(), "does not match --fingerprint") {
		t.Fatalf("mismatching --fingerprint: %v", err)
	}
	assertUnchanged(t, "refused grant", before, snapshot(t, f.root()))
	machineGrantFingerprint = code
	out, err := f.grant("y\n", f.other.mi.ID, "prod", false, false)
	if err != nil {
		t.Fatalf("grant: %v\n%s", err, out)
	}
	for _, want := range []string{"Machine code matches --fingerprint", "Machine code", code, "Access granted"} {
		if !strings.Contains(out, want) {
			t.Fatalf("output lacks %q:\n%s", want, out)
		}
	}
}
