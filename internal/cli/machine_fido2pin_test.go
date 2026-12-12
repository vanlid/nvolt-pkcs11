package cli

import (
	"runtime"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/keyprovider"
	"github.com/iluxav/nvolt/internal/testhome"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/types"
)

// fido2PINHome is a home whose machine-info.json has key source src.
func fido2PINHome(t *testing.T, src *types.KeySource) {
	t.Helper()
	testhome.Set(t, t.TempDir())
	t.Cleanup(keyprovider.ForgetFIDO2PIN)
	mi, err := vault.InitializeMachine("")
	if err != nil {
		t.Fatal(err)
	}
	hp, err := vault.GetHomePaths()
	if err != nil {
		t.Fatal(err)
	}
	mi.KeySource = src
	if err := vault.SaveMachineInfo(hp.MachineInfo, mi); err != nil {
		t.Fatal(err)
	}
}

func localFIDO2PIN(t *testing.T) string {
	t.Helper()
	mi, err := vault.LoadMachineInfo()
	if err != nil {
		t.Fatal(err)
	}
	return mi.KeySource.FIDO2PIN
}

func TestSetFIDO2PIN(t *testing.T) {
	skipOnWindowsSharedPIN(t)
	fido2PINHome(t, &types.KeySource{Source: "pkcs11", Module: "/opensc.so", PinMode: "prompt", PQSealer: keyprovider.SealerFIDO2})
	if err := runSetFIDO2PIN("same"); err != nil {
		t.Fatal(err)
	}
	if got := localFIDO2PIN(t); got != types.FIDO2PINSameAsPKCS11 {
		t.Fatalf("after same: %q", got)
	}
	mi, _ := vault.LoadMachineInfo()
	if mi.KeySource.Module != "/opensc.so" || mi.KeySource.PQSealer != keyprovider.SealerFIDO2 {
		t.Fatalf("other key source fields changed: %+v", mi.KeySource)
	}
	if err := runSetFIDO2PIN("ask"); err != nil {
		t.Fatal(err)
	}
	if got := localFIDO2PIN(t); got != types.FIDO2PINAsk {
		t.Fatalf("after ask: %q", got)
	}
	if err := runSetFIDO2PIN("maybe"); err == nil {
		t.Fatal("unknown value accepted")
	}
}

func TestSetFIDO2PINRefusals(t *testing.T) {
	skipOnWindowsSharedPIN(t)
	fido2PINHome(t, &types.KeySource{Source: "pkcs11", PinMode: "none", PQSealer: keyprovider.SealerFIDO2})
	if err := runSetFIDO2PIN("same"); err == nil || !strings.Contains(err.Error(), "pin_mode none") {
		t.Fatalf("pin_mode none: %v", err)
	}
	fido2PINHome(t, &types.KeySource{Source: "software", PQSealer: keyprovider.SealerFIDO2})
	if err := runSetFIDO2PIN("same"); err == nil {
		t.Fatal("software machine accepted")
	}
	if got := localFIDO2PIN(t); got != "" {
		t.Fatalf("refused command wrote %q", got)
	}

	old := fido2PINGOOS
	t.Cleanup(func() { fido2PINGOOS = old })
	fido2PINGOOS = "windows"
	fido2PINHome(t, &types.KeySource{Source: "pkcs11", PinMode: "prompt", PQSealer: keyprovider.SealerFIDO2})
	if err := runSetFIDO2PIN("same"); err == nil || !strings.Contains(err.Error(), "Windows") {
		t.Fatalf("windows: %v", err)
	}
}

func TestFIDO2PINStatus(t *testing.T) {
	old := fido2PINGOOS
	t.Cleanup(func() { fido2PINGOOS = old })
	fido2PINGOOS = "darwin"
	yk := func(v, mode string) *types.KeySource {
		return &types.KeySource{Source: "pkcs11", PinMode: mode, PQSealer: keyprovider.SealerFIDO2, FIDO2PIN: v}
	}
	for _, c := range []struct {
		src  *types.KeySource
		want string
	}{
		{nil, ""},
		{&types.KeySource{Source: "pkcs11", PQSealer: keyprovider.SealerTPM}, ""},
		{&types.KeySource{Source: "software", PQSealer: keyprovider.SealerFIDO2}, ""},
		{yk("", "prompt"), "asked separately"},
		{yk("ask", "prompt"), "asked separately"},
		{yk("bogus", "prompt"), "asked separately"},
		{yk(types.FIDO2PINSameAsPKCS11, "env"), "same as the PIV PIN"},
		{yk(types.FIDO2PINSameAsPKCS11, "none"), "pin_mode none"},
	} {
		got := fido2PINStatus(c.src)
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Fatalf("%+v: %q, want %q", c.src, got, c.want)
		}
	}
	fido2PINGOOS = "windows"
	if got := fido2PINStatus(yk(types.FIDO2PINSameAsPKCS11, "prompt")); !strings.Contains(got, "Windows") {
		t.Fatalf("windows: %q", got)
	}
}

// The setting is local: a vault record never carries it.
func TestFIDO2PINStaysOutOfVault(t *testing.T) {
	testhome.Set(t, t.TempDir())
	vaultDir := t.TempDir()
	vaultPath := vaultDir + "/.nvolt"
	if err := vault.InitializeVaultDirectory(vaultPath); err != nil {
		t.Fatal(err)
	}
	mi, err := vault.InitializeMachine("")
	if err != nil {
		t.Fatal(err)
	}
	mi.KeySource = &types.KeySource{Source: "pkcs11", PinMode: "prompt", FIDO2PIN: types.FIDO2PINSameAsPKCS11}
	paths := vault.GetVaultPaths(vaultPath, "")
	if err := vault.AddMachineToVault(paths, mi); err != nil {
		t.Fatal(err)
	}
	got, err := vault.LoadMachineInfoFromFile(paths.GetMachineInfoPath(mi.ID))
	if err != nil {
		t.Fatal(err)
	}
	if got.KeySource == nil || got.KeySource.FIDO2PIN != "" || got.KeySource.Source != "pkcs11" {
		t.Fatalf("vault record key source: %+v", got.KeySource)
	}
	if mi.KeySource.FIDO2PIN != types.FIDO2PINSameAsPKCS11 {
		t.Fatal("caller's machine info changed")
	}
}

// skipOnWindowsSharedPIN: the shared PIV/FIDO2 PIN flag exists only on the
// libfido2 path (Mac/Linux); on Windows the Windows Security dialog asks for
// the FIDO2 PIN and pqvolt never sees it.
func skipOnWindowsSharedPIN(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shared PIV/FIDO2 PIN is Mac/Linux only (Windows asks for the FIDO2 PIN itself)")
	}
}
