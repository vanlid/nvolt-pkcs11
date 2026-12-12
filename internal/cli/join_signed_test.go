package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
)

func TestJoinSignedPromptsVaultID(t *testing.T) {
	forBoth(t, func(t *testing.T, org bool) {
		f := newSignedFixture(t, org)
		f.as(f.other)
		terminal(t, true)
		out, err := f.join("y\n", initOpts{})
		if err != nil {
			t.Fatalf("join: %v\n%s", err, out)
		}
		for _, want := range []string{"This vault is signed.", "Trust this vault? [y/N]: ", "Machine added to vault",
			"Ask a member to grant you: pqvolt machine grant " + f.other.mi.ID + " -e <env> (this also vouches for this machine)"} {
			if !strings.Contains(out, want) {
				t.Fatalf("output lacks %q:\n%s", want, out)
			}
		}
		data, err := os.ReadFile(f.abs("machines/" + f.other.mi.ID + ".json"))
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := members.VerifyMachineFile(data, f.other.mi.ID, f.vaultID); err != nil {
			t.Fatalf("machine file not self-signed: %v", err)
		}
		if org {
			if !strings.Contains(gitRun(t, f.bare, "ls-tree", "-r", "--name-only", "HEAD"), "machines/"+f.other.mi.ID+".json") {
				t.Fatal("join not pushed")
			}
		}
		// a member sees it as not a member yet
		f.as(f.laptop)
		f.pin()
		if org {
			gitRun(t, f.vaultPath(), "pull", "-q")
		}
		ms, err := f.open().Machines()
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, m := range ms {
			if m.Info.ID == f.other.mi.ID {
				found = true
				if m.Problem != "" || m.Status != members.StatusUnknown {
					t.Fatalf("joined machine: status %q problem %q", m.Status, m.Problem)
				}
			}
		}
		if !found {
			t.Fatal("joined machine not listed")
		}
	})
}

func TestJoinSignedFlagVaultID(t *testing.T) {
	forBoth(t, func(t *testing.T, org bool) {
		f := newSignedFixture(t, org)
		f.as(f.other)
		terminal(t, false)
		if org {
			// a fresh clone made by join itself
			if err := os.RemoveAll(f.vaultPath()); err != nil {
				t.Fatal(err)
			}
			f.redirectGitHub()
		}
		before := snapshot(t, filepath.Join(f.projDir))
		_, err := f.join("", initOpts{vaultID: otherVaultID(t)})
		if !errors.Is(err, vaultops.ErrVaultIDMismatch) {
			t.Fatalf("wrong --vault-id: %v", err)
		}
		if org {
			if _, err := os.Stat(f.vaultPath()); !os.IsNotExist(err) {
				t.Fatal("fresh clone left behind after a vault ID mismatch")
			}
		} else {
			assertUnchanged(t, "mismatched join", before, snapshot(t, f.projDir))
		}
		hp, _ := vault.GetHomePaths()
		if ents, _ := os.ReadDir(filepath.Join(hp.Root, "trust")); len(ents) > 0 {
			t.Fatal("trust file written after a mismatch")
		}
		out, err := f.join("", initOpts{vaultID: f.vaultID})
		if err != nil {
			t.Fatalf("right --vault-id: %v\n%s", err, out)
		}
		if strings.Contains(out, "Trust this vault") {
			t.Fatal("prompted although --vault-id was given")
		}
		if f.trustStore().Pinned() != f.vaultID {
			t.Fatal("not pinned")
		}
		if !vault.FileExists(f.abs("machines/" + f.other.mi.ID + ".json")) {
			t.Fatal("machine not published")
		}
	})
}

// Joining an unsigned vault is unchanged: AddMachineToVault's file, no
// trust store, no pq key added.
func TestJoinUnsignedUnchanged(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	h := newSHome(t, "joiner")
	out, err := captureStdout(func() error { return runInit("", nil, initOpts{}) })
	if err != nil {
		t.Fatalf("join: %v\n%s", err, out)
	}
	if !strings.Contains(out, "Machine added to vault") || strings.Contains(out, "Vault ID") || strings.Contains(out, "Signed vault") {
		t.Fatalf("output:\n%s", out)
	}
	got, err := os.ReadFile(vault.GetVaultPaths(f.vaultPath, "").GetMachineInfoPath(h.mi.ID))
	if err != nil {
		t.Fatal(err)
	}
	ref := filepath.Join(t.TempDir(), ".nvolt")
	_ = vault.InitializeVaultDirectory(ref)
	if err := vault.AddMachineToVault(vault.GetVaultPaths(ref, ""), h.mi); err != nil {
		t.Fatal(err)
	}
	want, _ := os.ReadFile(vault.GetVaultPaths(ref, "").GetMachineInfoPath(h.mi.ID))
	if string(got) != string(want) {
		t.Fatalf("joined machine file changed:\n%s\nwant\n%s", got, want)
	}
	hp, _ := vault.GetHomePaths()
	if _, err := os.Stat(filepath.Join(hp.Root, "trust")); !os.IsNotExist(err) {
		t.Fatal("trust store written for an unsigned vault")
	}
	if mi, _ := vault.LoadMachineInfo(); mi.PQ != nil {
		t.Fatal("joining an unsigned vault added a pq key")
	}
}
