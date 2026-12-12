package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/keyprovider"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/sign"
)

// initSigned runs `init` as the current home (signed by default) and
// returns the new vault ID (from the trust store).
func (f *signedFixture) initVault(opts initOpts) (string, error) {
	f.t.Helper()
	repo := ""
	if f.org {
		f.clone(f.cur)
		repo = "acme/vault"
	}
	return captureStdout(func() error { return runInit(repo, nil, opts) })
}

func TestInitLocalSignedByDefault(t *testing.T) {
	f := newSignedBareFixture(t, false)
	out, err := f.initVault(initOpts{})
	if err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}
	root := f.root()
	if root != filepath.Join(f.projDir, ".nvolt", ".nvolt") {
		t.Fatalf("content root %s", root)
	}
	for _, p := range []string{members.GenesisPath, "machines/" + model.MarkerFileName, "machines/" + model.SignedMarkerFileName, model.PolicyFileName} {
		if _, err := os.Stat(f.abs(p)); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
	}
	pol, _ := os.ReadFile(f.abs(model.PolicyFileName))
	if !strings.Contains(string(pol), `"sig"`) || !strings.Contains(string(pol), `"signed"`) {
		t.Fatalf("policy.json not signed:\n%s", pol)
	}
	f.vaultID = f.trustStore().Pinned()
	if f.vaultID == "" {
		t.Fatal("vault ID not pinned")
	}
	if want := "Signed vault created. Vault ID: " + sign.ShortVaultID(f.vaultID) + " (" + f.vaultID + ")"; !strings.Contains(out, want) {
		t.Fatalf("output lacks %q:\n%s", want, out)
	}
	f.assertClean()
}

func TestInitGlobalSignedByDefault(t *testing.T) {
	f := newSignedBareFixture(t, true)
	out, err := f.initVault(initOpts{})
	if err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}
	files := gitRun(t, f.bare, "ls-tree", "-r", "--name-only", "HEAD")
	for _, want := range []string{members.GenesisPath, model.PolicyFileName, "machines/" + f.laptop.mi.ID + ".json", "machines/" + model.SignedMarkerFileName} {
		if !strings.Contains(files, want) {
			t.Fatalf("pushed tree lacks %s:\n%s", want, files)
		}
	}
	f.vaultID = f.trustStore().Pinned()
	if msg := gitRun(t, f.bare, "log", "-1", "--format=%s"); msg != "Create signed vault "+sign.ShortVaultID(f.vaultID) {
		t.Fatalf("commit message %q", msg)
	}
	if st := gitRun(t, f.vaultPath(), "status", "--porcelain"); st != "" {
		t.Fatalf("clone not clean:\n%s", st)
	}
	f.assertClean()
}

func TestInitUnsignedIsUpstreamFormat(t *testing.T) {
	f := newSignedBareFixture(t, false)
	out, err := f.initVault(initOpts{unsigned: true})
	if err != nil {
		t.Fatalf("init --unsigned: %v\n%s", err, out)
	}
	for _, p := range []string{members.Dir, "machines/" + model.SignedMarkerFileName, model.PolicyFileName, "machines/" + model.MarkerFileName} {
		if _, err := os.Stat(f.abs(p)); !os.IsNotExist(err) {
			t.Fatalf("%s exists in an unsigned vault (%v)", p, err)
		}
	}
	got, err := os.ReadFile(f.abs("machines/" + f.laptop.mi.ID + ".json"))
	if err != nil {
		t.Fatal(err)
	}
	ref := filepath.Join(t.TempDir(), ".nvolt")
	if err := vault.InitializeVaultDirectory(ref); err != nil {
		t.Fatal(err)
	}
	mi, _ := vault.LoadMachineInfo()
	if err := vault.AddMachineToVault(vault.GetVaultPaths(ref, ""), mi); err != nil {
		t.Fatal(err)
	}
	want, _ := os.ReadFile(vault.GetVaultPaths(ref, "").GetMachineInfoPath(mi.ID))
	if string(got) != string(want) {
		t.Fatalf("machine file differs from the 1.0.25.3 format:\n%s\nwant\n%s", got, want)
	}
	if mi.PQ != nil {
		t.Fatal("--unsigned must not add a pq key")
	}
	hp, _ := vault.GetHomePaths()
	if _, err := os.Stat(filepath.Join(hp.Root, "trust")); !os.IsNotExist(err) {
		t.Fatal("trust store written for an unsigned vault")
	}
}

func TestInitSignedAddsPQKey(t *testing.T) {
	forBoth(t, func(t *testing.T, org bool) {
		f := newSignedBareFixture(t, org)
		if f.laptop.mi.PQ != nil {
			t.Fatal("fixture machine already has pq")
		}
		out, err := f.initVault(initOpts{})
		if err != nil {
			t.Fatalf("init: %v\n%s", err, out)
		}
		if !strings.Contains(out, "Adding a post-quantum key to this machine (signed vaults need one)") {
			t.Fatalf("no pq notice:\n%s", out)
		}
		f.laptop.reload(t)
		if f.laptop.mi.PQ == nil || f.laptop.mi.KeySource == nil || f.laptop.mi.KeySource.PQSealer != keyprovider.SealerSoftware {
			t.Fatalf("machine-info after signed init: %+v %+v", f.laptop.mi.PQ, f.laptop.mi.KeySource)
		}
		if f.laptop.mi.Signing == nil {
			t.Fatal("no signing block in machine-info.json")
		}
		vm, err := findVaultMachine(vault.GetVaultPaths(f.vaultPath(), ""), f.laptop.mi.ID)
		if err != nil || vm.PQ == nil || vm.PQ.PublicKey != f.laptop.mi.PQ.PublicKey || vm.Signing == nil {
			t.Fatalf("vault machine file: %+v, %v", vm, err)
		}
	})
}

func TestUnsignedFlagOnExistingVaultRefused(t *testing.T) {
	forBoth(t, func(t *testing.T, org bool) {
		f := newSignedFixture(t, org)
		f.as(f.other)
		repo := ""
		if org {
			repo = "acme/vault"
		}
		_, err := captureStdout(func() error { return runInit(repo, nil, initOpts{unsigned: true}) })
		if err == nil || err.Error() != "--unsigned only applies when a new vault is created; this vault already exists" {
			t.Fatalf("got %v", err)
		}
	})
}

// Review B-L3: when pinning the new vault ID fails, init leaves no signed
// vault behind, and a later init succeeds.
func TestInitLocalPinFailureCreatesNothing(t *testing.T) {
	f := newSignedBareFixture(t, false)
	hp, err := vault.GetHomePaths()
	if err != nil {
		t.Fatal(err)
	}
	trustDir := filepath.Join(hp.Root, "trust")
	if err := os.RemoveAll(trustDir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(trustDir, []byte("not a directory\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := f.initVault(initOpts{})
	if err == nil || !strings.Contains(err.Error(), "nothing was created") {
		t.Fatalf("init with a broken trust store: %v\n%s", err, out)
	}
	// Nothing at all is left: a leftover vault directory would make the next
	// init continue as an existing, unsigned vault.
	if _, err := os.Stat(filepath.Join(f.projDir, ".nvolt")); !os.IsNotExist(err) {
		t.Fatalf("vault directory left behind: %v", err)
	}
	if err := os.Remove(trustDir); err != nil {
		t.Fatal(err)
	}
	out, err = f.initVault(initOpts{})
	if err != nil {
		t.Fatalf("init after fixing the trust store: %v\n%s", err, out)
	}
	if f.trustStore().Pinned() == "" || !strings.Contains(out, "Signed vault created") {
		t.Fatalf("second init did not create a signed vault:\n%s", out)
	}
}
