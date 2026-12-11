package cli

import (
	"errors"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
	"os"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/sign"
)

// newOptInFixture: an UNSIGNED vault (both homes with pq keys): laptop
// created it and pushed prod (and, org: a second project "web"); other
// joined and was granted prod.
func newOptInFixture(t *testing.T, org bool) *signedFixture {
	t.Helper()
	f := newSignedBareFixture(t, org)
	f.as(f.other)
	givePQHome(t, f.other)
	f.as(f.laptop)
	givePQHome(t, f.laptop)
	if out, err := f.initVault(initOpts{unsigned: true}); err != nil {
		t.Fatalf("init --unsigned: %v\n%s", err, out)
	}
	if out, err := f.push("prod", "API_KEY=s3cret"); err != nil {
		t.Fatalf("push: %v\n%s", err, out)
	}
	if org {
		if out, err := captureStdout(func() error { return runPush("", "prod", "web", []string{"W=1"}, false) }); err != nil {
			t.Fatalf("push web: %v\n%s", err, out)
		}
	}
	f.as(f.other)
	if org {
		f.clone(f.other)
	}
	if out, err := f.join("", initOpts{}); err != nil {
		t.Fatalf("other join: %v\n%s", err, out)
	}
	f.as(f.laptop)
	if out, err := withStdin(t, "y\n", func() error { return runMachineGrant(f.other.mi.ID, "prod", "") }); err != nil {
		t.Fatalf("grant: %v\n%s", err, out)
	}
	return f
}

func (f *signedFixture) optIn(input string, yes bool) (string, error) {
	f.t.Helper()
	return withStdin(f.t, input, func() error { return runVaultPolicy("", false, true, yes) })
}

func TestPolicySignedOptIn(t *testing.T) {
	forBoth(t, func(t *testing.T, org bool) {
		f := newOptInFixture(t, org)
		out, err := f.optIn("y\n", false)
		if err != nil {
			t.Fatalf("opt-in: %v\n%s", err, out)
		}
		for _, want := range []string{
			"This switches the vault to signed changes. It cannot be undone.",
			f.other.mi.ID + "  pending",
			"Switch to signed changes? [y/N]: ",
			"Vault switched to signed changes. Vault ID: ",
		} {
			if !strings.Contains(out, want) {
				t.Fatalf("output lacks %q:\n%s", want, out)
			}
		}
		f.vaultID = f.trustStore().Pinned()
		if f.vaultID == "" {
			t.Fatal("not pinned")
		}
		if org {
			if msg := gitRun(t, f.bare, "log", "-1", "--format=%s"); msg != "Switch vault to signed changes ("+sign.ShortVaultID(f.vaultID)+")" {
				t.Fatalf("commit message %q", msg)
			}
			if st := gitRun(t, f.vaultPath(), "status", "--porcelain"); st != "" {
				t.Fatalf("not committed:\n%s", st)
			}
		}
		if vault.FileExists(f.abs(f.plp("keyinfo.json"))) {
			t.Fatal("old keyinfo.json kept")
		}
		for _, p := range f.problems() {
			if p.Kind != "pending-member" {
				t.Fatalf("VerifyAll: %+v", p)
			}
		}
		if out, err := f.pullOut("prod"); err != nil || !strings.Contains(out, "API_KEY='s3cret'") {
			t.Fatalf("pull after opt-in: %v\n%s", err, out)
		}
	})
}

func TestPolicySignedRefusesMissingAccess(t *testing.T) {
	f := newOptInFixture(t, true)
	// other creates an environment laptop cannot open
	f.as(f.other)
	gitRun(t, f.vaultPath(), "pull", "-q")
	if out, err := f.push("secret-env", "X=1"); err != nil {
		t.Fatalf("other push: %v\n%s", err, out)
	}
	f.as(f.laptop)
	_, err := f.optIn("y\n", true)
	if err == nil || !strings.Contains(err.Error(), "the opting-in machine has no access to: app/secret-env") {
		t.Fatalf("got %v", err)
	}
	if st := gitRun(t, f.vaultPath(), "status", "--porcelain"); st != "" {
		t.Fatalf("files changed:\n%s", st)
	}
	if vault.FileExists(f.abs(members.Dir)) {
		t.Fatal("genesis written")
	}
}

func TestPolicySignedOneWay(t *testing.T) {
	f := newSignedFixture(t, false)
	_, err := f.optIn("", true)
	if !errors.Is(err, errAlreadySigned) || err.Error() != "the vault is already signed (the switch is one-way)" {
		t.Fatalf("got %v", err)
	}
}

func TestPolicyMinSchemeV1RefusedWhenSigned(t *testing.T) {
	f := newSignedFixture(t, false)
	before := snapshot(t, f.root())
	_, err := captureStdout(func() error { return runVaultPolicy("v1", true, false, false) })
	if err == nil || err.Error() != "signed vaults require min_scheme hybrid" {
		t.Fatalf("got %v", err)
	}
	out, err := captureStdout(func() error { return runVaultPolicy("", false, false, false) })
	if err != nil || !strings.Contains(out, "min_scheme: hybrid") || !strings.Contains(out, "signed: true") {
		t.Fatalf("show: %v\n%s", err, out)
	}
	assertUnchanged(t, "policy on a signed vault", before, snapshot(t, f.root()))
}

func TestOtherMachineShowAndAsk(t *testing.T) {
	forBoth(t, func(t *testing.T, org bool) {
		f := newOptInFixture(t, org)
		if out, err := f.optIn("", true); err != nil {
			t.Fatalf("opt-in: %v\n%s", err, out)
		}
		f.vaultID = f.trustStore().Pinned()
		f.as(f.other)
		terminal(t, true)
		out, err := withStdin(t, "y\n", func() error { return runPull("prod", nil, false) })
		if err != nil {
			t.Fatalf("other pull: %v\n%s", err, out)
		}
		for _, want := range []string{
			"This vault switched to signed changes (one-way).",
			"  Vault ID: " + sign.ShortVaultID(f.vaultID),
			"    " + f.laptop.mi.ID + "  signing ",
			"    " + f.other.mi.ID + "  pending",
			"Ask a member to vouch for this machine: pqvolt machine vouch " + f.other.mi.ID,
			"API_KEY=s3cret",
		} {
			if !strings.Contains(out, want) {
				t.Fatalf("output lacks %q:\n%s", want, out)
			}
		}
		if f.trustStore().Pinned() != f.vaultID {
			t.Fatal("other did not pin")
		}
		f.other.reload(t)
		vm, err := findVaultMachine(vault.GetVaultPaths(f.vaultPath(), ""), f.other.mi.ID)
		if err != nil || vm.Signing == nil || vm.Signing.Fingerprint != f.other.mi.Signing.Fingerprint {
			t.Fatalf("signing block not published: %+v %v", vm, err)
		}
		if st := f.open().State.StatusOf(f.other.mi.ID); st != members.StatusPending {
			t.Fatalf("status %s, want pending", st)
		}
		// laptop vouches
		f.as(f.laptop)
		// --yes needs --fingerprint: the code the device shows (review 25.4 B-M2)
		if _, err := withStdin(t, "", func() error { return runMachineVouch(f.other.mi.ID, true) }); err == nil {
			t.Fatal("vouch --yes without --fingerprint")
		}
		machineVouchFingerprint, _ = vaultops.ApprovalCode(f.other.mi, true)
		defer func() { machineVouchFingerprint = "" }()
		if out, err := withStdin(t, "", func() error { return runMachineVouch(f.other.mi.ID, true) }); err != nil {
			t.Fatalf("vouch: %v\n%s", err, out)
		}
		if st := f.open().State.StatusOf(f.other.mi.ID); st != members.StatusMember {
			t.Fatalf("status after vouch %s", st)
		}
		f.assertClean()
	})
}

// Unsigned vault: policy changes behave as before and write no signed files.
func TestPolicyUnsignedUnchanged(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	if out, err := captureStdout(func() error { return runVaultPolicy("v1", true, false, false) }); err != nil {
		t.Fatalf("policy: %v\n%s", err, out)
	}
	root := vault.GetVaultPaths(f.vaultPath, "")
	pol, _ := os.ReadFile(root.Root + "/.nvolt/" + model.PolicyFileName)
	if strings.Contains(string(pol), "signed") || strings.Contains(string(pol), "sig") {
		t.Fatalf("unsigned policy changed:\n%s", pol)
	}
}
