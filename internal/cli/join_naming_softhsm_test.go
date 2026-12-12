//go:build pkcs11

package cli

import (
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/hsmtest"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/types"
)

// rc2 join naming UX (PC finding 1) end to end on a SoftHSM token: `join
// --pkcs11` checks the vault for the on-card key before it names a machine;
// a known key is adopted under the vault's ID only, a refused adoption
// leaves no identity behind, and an unknown key is enrolled as before.
func TestJoinPKCS11ChecksVaultBeforeNaming(t *testing.T) {
	mod := hsmtest.Provision(t)
	uri := "pkcs11:token=" + hsmtest.TokenLabel + ";id=%01;type=private"
	join := []string{"join", "--pkcs11", "--pkcs11-module", mod, "--pkcs11-uri", uri, "--pkcs11-pin-mode", "env", "--adopt-identity"}

	// The token key's machine-info, as another computer registered it.
	explicitKeySourceHome(t)
	if err := runCLIArgs(t, "machine", "init", "--pkcs11", "--pkcs11-module", mod, "--pkcs11-uri", uri, "--pkcs11-pin-mode", "env"); err != nil {
		t.Fatal(err)
	}
	old := *readMachineInfo(t)
	old.ID = "m-oldpc-reg"
	old.Hostname = "oldpc"

	// plantVault makes ./.nvolt a project vault listing m.
	plantVault := func(t *testing.T, work string, m *types.MachineInfo) {
		t.Helper()
		vp := work + "/.nvolt"
		if err := vault.InitializeVaultDirectory(vp); err != nil {
			t.Fatal(err)
		}
		if m != nil {
			if err := vault.AddMachineToVault(vault.GetVaultPaths(vp, ""), m); err != nil {
				t.Fatal(err)
			}
		}
	}

	t.Run("refused adoption leaves nothing", func(t *testing.T) {
		home, work := explicitKeySourceHome(t)
		m := old
		m.PQ = attackerPQ(t, m.ID, newFakeAuthenticator()) // sealed with another security key
		m.KeySource = &types.KeySource{Source: pkcs11Name, PQSealer: "fido2"}
		plantVault(t, work, &m)
		useAuthenticator(t, newFakeAuthenticator())
		out, err := runCLIArgsOut(t, join...)
		if err == nil || !strings.Contains(err.Error(), "registered in the vault as machine m-oldpc-reg") ||
			!strings.Contains(err.Error(), "not adopting it (nothing changed)") {
			t.Fatalf("want a refused adoption: %v\n%s", err, out)
		}
		if strings.Contains(out, "is now backed by the on-card key") || strings.Contains(out, "Machine ID") {
			t.Errorf("a new identity was named:\n%s", out)
		}
		assertNothingCreated(t, home, t.TempDir())
	})

	t.Run("known key adopts the vault's ID", func(t *testing.T) {
		_, work := explicitKeySourceHome(t)
		m := old
		plantVault(t, work, &m)
		out, err := runCLIArgsOut(t, join...)
		if err != nil {
			t.Fatalf("join: %v\n%s", err, out)
		}
		check := strings.Index(out, "Checking whether the vault already knows this key")
		known := strings.Index(out, "This key is already registered in the vault as machine")
		if check < 0 || known < check || !strings.Contains(out, "m-oldpc-reg") {
			t.Errorf("want the check, then the adoption of m-oldpc-reg:\n%s", out)
		}
		if strings.Contains(out, "is now backed by the on-card key") || strings.Count(out, "Machine ID") != 1 {
			t.Errorf("a new identity was named:\n%s", out)
		}
		if mi := readMachineInfo(t); mi.ID != "m-oldpc-reg" || mi.KeySource == nil || mi.KeySource.Source != pkcs11Name {
			t.Fatalf("machine-info: %+v", mi)
		}
	})

	t.Run("unknown key enrols as before", func(t *testing.T) {
		_, work := explicitKeySourceHome(t)
		plantVault(t, work, nil)
		out, err := runCLIArgsOut(t, join...)
		if err != nil {
			t.Fatalf("join: %v\n%s", err, out)
		}
		mi := readMachineInfo(t)
		for _, want := range []string{"Checking whether the vault already knows this key", "Machine " + mi.ID + " is now backed by the on-card key", "Machine added to vault"} {
			if !strings.Contains(out, want) {
				t.Errorf("output lacks %q:\n%s", want, out)
			}
		}
	})
}
