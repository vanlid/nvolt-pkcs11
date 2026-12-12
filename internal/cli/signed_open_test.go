package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
)

func forBoth(t *testing.T, f func(t *testing.T, org bool)) {
	for _, org := range []bool{false, true} {
		name := "project"
		if org {
			name = "org"
		}
		t.Run(name, func(t *testing.T) { f(t, org) })
	}
}

func TestOpenSignedPromptsAndPins(t *testing.T) {
	forBoth(t, func(t *testing.T, org bool) {
		f := newSignedFixture(t, org)
		f.as(f.other)
		terminal(t, true)
		out, err := withStdin(t, "y\n", func() error {
			sc, err := openSigned(f.vaultPath(), f.project)
			if err == nil && sc == nil {
				t.Fatal("signed vault opened as unsigned")
			}
			return err
		})
		if err != nil {
			t.Fatalf("open: %v\n%s", err, out)
		}
		for _, want := range []string{
			"This vault is signed.\n",
			"  Vault ID: " + sign.ShortVaultID(f.vaultID) + "  (" + f.vaultID + ")\n",
			"  Members:\n",
			"    " + f.laptop.mi.ID + "  signing " + f.laptop.mi.Signing.Fingerprint + "\n",
			"Compare the vault ID with 'pqvolt vault show' on a machine you trust.\n",
			"Trust this vault? [y/N]: ",
		} {
			if !strings.Contains(out, want) {
				t.Fatalf("prompt lacks %q:\n%s", want, out)
			}
		}
		if got := f.trustStore().Pinned(); got != f.vaultID {
			t.Fatalf("pinned %q", got)
		}
		// second open: no prompt (no terminal, no answer)
		terminal(t, false)
		out, err = captureStdout(func() error { _, err := openSigned(f.vaultPath(), f.project); return err })
		if err != nil || strings.Contains(out, "Trust this vault") {
			t.Fatalf("second open: %v\n%s", err, out)
		}
	})
}

func TestOpenSignedPromptNo(t *testing.T) {
	f := newSignedFixture(t, false)
	f.as(f.other)
	terminal(t, true)
	_, err := withStdin(t, "n\n", func() error { _, err := openSigned(f.vaultPath(), ""); return err })
	if !errors.Is(err, ErrAborted) {
		t.Fatalf("want ErrAborted, got %v", err)
	}
	if _, err := os.Stat(f.trustFile()); !os.IsNotExist(err) {
		t.Fatalf("trust file written after 'n': %v", err)
	}
}

func otherVaultID(t *testing.T) string {
	t.Helper()
	seed, _ := sign.GenerateSeed()
	k, err := sign.NewKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Wipe()
	return sign.VaultID(k.Public())
}

func TestOpenSignedEnvVaultID(t *testing.T) {
	f := newSignedFixture(t, false)
	f.as(f.other)
	terminal(t, false)
	t.Setenv(vaultIDEnv, otherVaultID(t))
	_, err := captureStdout(func() error { _, err := openSigned(f.vaultPath(), ""); return err })
	if !errors.Is(err, vaultops.ErrVaultIDMismatch) {
		t.Fatalf("wrong ID: want ErrVaultIDMismatch, got %v", err)
	}
	if _, err := os.Stat(f.trustFile()); !os.IsNotExist(err) {
		t.Fatal("trust file written after a mismatch")
	}
	t.Setenv(vaultIDEnv, f.vaultID)
	out, err := captureStdout(func() error { _, err := openSigned(f.vaultPath(), ""); return err })
	if err != nil {
		t.Fatalf("right ID: %v", err)
	}
	if strings.Contains(out, "Trust this vault") {
		t.Fatal("prompted although PQVOLT_VAULT_ID was set")
	}
	if f.trustStore().Pinned() != f.vaultID {
		t.Fatal("not pinned")
	}
}

func TestOpenSignedNonInteractiveRefused(t *testing.T) {
	f := newSignedFixture(t, false)
	f.as(f.other)
	terminal(t, false)
	t.Setenv(vaultIDEnv, "")
	_, err := openSigned(f.vaultPath(), "")
	want := "signed vault: not trusted yet: confirm vault ID " + sign.ShortVaultID(f.vaultID) +
		" (run the command in a terminal, or pass --vault-id / set PQVOLT_VAULT_ID)"
	if err == nil || err.Error() != want {
		t.Fatalf("got %v\nwant %s", err, want)
	}
	if !errors.Is(err, vaultops.ErrNotPinned) {
		t.Fatal("must match ErrNotPinned")
	}
}

func TestDowngradeRefusedEveryCommand(t *testing.T) {
	forBoth(t, func(t *testing.T, org bool) {
		f := newSignedFixture(t, org)
		f.pin()
		if err := os.RemoveAll(filepath.Join(f.root(), members.Dir)); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(f.root(), "machines", model.SignedMarkerFileName)); err != nil {
			t.Fatal(err)
		}
		f.gitCommitPush("downgrade")
		cmds := map[string]func() error{
			"pull":         func() error { return runPull("prod", nil, false) },
			"push":         func() error { return runPush("", "prod", "", []string{"A=1"}, false) },
			"grant":        func() error { return runMachineGrant(f.other.mi.ID, "prod", "") },
			"sync":         func() error { return runSync(false, "prod", false) },
			"rotate":       func() error { _, err := rotate(t, "", "prod", false); return err },
			"machine rm":   func() error { return runMachineRmWith([]string{f.other.mi.ID}, false, false) },
			"machine list": runMachineList,
			"machine add":  func() error { return runMachineAdd("ci", machineAddSource{}) },
			"vault show":   runVaultShow,
			"vault verify": func() error { return runVaultVerify(false, false) },
			"vault policy": func() error { return runVaultPolicy("hybrid", true, false, false) },
			"status":       runStatus,
			"run":          func() error { return runWithSecrets("prod", nil, []string{"true"}) },
			"join":         func() error { return runInit(f.repoArg(), nil, initOpts{}) },
		}
		for name, run := range cmds {
			_, err := withStdin(t, "y\n", run)
			if !errors.Is(err, vaultops.ErrDowngrade) {
				t.Errorf("%s: want ErrDowngrade, got %v", name, err)
			}
		}
	})
}

func TestVaultLocationForms(t *testing.T) {
	f := newSignedFixture(t, true)
	loc, err := vaultLocation(f.vaultPath())
	if err != nil || !strings.HasPrefix(loc, "remote:") || strings.HasSuffix(loc, "#.nvolt") {
		t.Fatalf("org clone: %q, %v", loc, err)
	}
	// project vault in a repo with an origin
	proj := t.TempDir()
	gitRun(t, proj, "init", "-q")
	gitRun(t, proj, "remote", "add", "origin", "git@github.com:Acme/App.git")
	loc, err = vaultLocation(filepath.Join(proj, ".nvolt"))
	// review 25.4 A6: GitHub owner/repo are lowercased (was "Acme/App")
	if err != nil || loc != "remote:github.com/acme/app#.nvolt" {
		t.Fatalf("project with origin: %q, %v", loc, err)
	}
	// no remote
	plain := t.TempDir()
	loc, err = vaultLocation(filepath.Join(plain, ".nvolt"))
	if err != nil || !strings.HasPrefix(loc, "path:") || !strings.HasSuffix(loc, "#.nvolt") {
		t.Fatalf("no remote: %q, %v", loc, err)
	}
}

func TestUnsignedOpenUnchanged(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	sc, err := openSigned(f.vaultPath, "")
	if err != nil || sc != nil {
		t.Fatalf("unsigned: %v, %v", sc, err)
	}
	hp, _ := vault.GetHomePaths()
	if _, err := os.Stat(filepath.Join(hp.Root, "trust")); !os.IsNotExist(err) {
		t.Fatal("trust directory created for an unsigned vault")
	}
}
