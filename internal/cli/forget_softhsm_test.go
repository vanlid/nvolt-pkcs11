//go:build pkcs11

package cli

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/hsmtest"
	"github.com/iluxav/nvolt/internal/vault"
)

// softhsmIDCount counts the objects with CKA_ID idHex on the fixture token.
func softhsmIDCount(t *testing.T, mod, idHex string) int {
	t.Helper()
	out, err := exec.Command("pkcs11-tool", "--module", mod, "--token-label", hsmtest.TokenLabel,
		"--login", "--pin", hsmtest.PIN, "--list-objects").CombinedOutput()
	if err != nil {
		t.Fatalf("pkcs11-tool: %v\n%s", err, out)
	}
	n := 0
	for _, line := range strings.Split(string(out), "\n") {
		if f := strings.Fields(line); len(f) == 2 && f[0] == "ID:" && f[1] == idHex {
			n++
		}
	}
	return n
}

func rebindTo(t *testing.T, pkcs11On bool, module, uri string) string {
	t.Helper()
	rebindPKCS11, rebindSoftware = pkcs11On, !pkcs11On
	rebindModule, rebindURI, rebindPinMode, rebindPrivkey = module, uri, "env", ""
	out, err := captureStdout(runRebind)
	if err != nil {
		t.Fatalf("rebind (pkcs11=%v): %v\n%s", pkcs11On, err, out)
	}
	return out
}

// rc2 item 26 on SoftHSM, through the CLI: software key imported to the
// token, rebind --pkcs11, rebind --software (the token copy is recorded as
// retired), then `machine forget --retired --yes` destroys the token copy
// (and only it); a full forget of a token machine destroys its key pair.
func TestForgetSoftHSMRetiredAfterRebind(t *testing.T) {
	mod := hsmtest.Provision(t)
	t.Setenv("NVOLT_PKCS11_PIN", hsmtest.PIN)
	noKeychain(t)
	terminal(t, false)
	hp := freshHome(t)
	t.Chdir(t.TempDir())
	if _, err := vault.InitializeMachine("fsh"); err != nil {
		t.Fatal(err)
	}
	if err := runPKCS11Import(mod, hsmtest.TokenLabel, "imported", "09", hp.PrivateKey, "env"); err != nil {
		t.Fatalf("import: %v", err)
	}
	uri := "pkcs11:token=" + hsmtest.TokenLabel + ";id=%09;type=private"
	out := rebindTo(t, true, mod, uri)
	if !strings.Contains(out, "pqvolt machine forget --retired") {
		t.Fatalf("rebind --pkcs11 does not offer the software copy:\n%s", out)
	}
	out = rebindTo(t, false, "", "")
	if !strings.Contains(out, "pqvolt machine forget --retired") {
		t.Fatalf("rebind --software does not offer the token copy:\n%s", out)
	}
	if softhsmIDCount(t, mod, "09") != 2 {
		t.Fatal("rebind touched the token key")
	}
	out, err := forget(t, "", true, false, true)
	if err != nil {
		t.Fatalf("forget --retired: %v\n%s", err, out)
	}
	if n := softhsmIDCount(t, mod, "09"); n != 0 {
		t.Fatalf("token copy still there (%d objects):\n%s", n, out)
	}
	if softhsmIDCount(t, mod, "01") != 2 || softhsmIDCount(t, mod, "02") != 2 {
		t.Fatal("other token keys were touched")
	}
	if !vault.FileExists(hp.PrivateKey) || !vault.FileExists(hp.MachineInfo) {
		t.Fatal("--retired deleted the current software key or identity")
	}
	// Nothing left: a second run has nothing to do.
	if out, err := forget(t, "", true, false, true); err != nil || !strings.Contains(out, "Nothing to forget") {
		t.Fatalf("second run: %v\n%s", err, out)
	}
}

func TestForgetSoftHSMMachine(t *testing.T) {
	mod := hsmtest.Provision(t)
	t.Setenv("NVOLT_PKCS11_PIN", hsmtest.PIN)
	noKeychain(t)
	hp := freshHome(t)
	t.Chdir(t.TempDir())
	if _, err := captureStdout(func() error {
		return enrollPKCS11Machine(mod, "pkcs11:token="+hsmtest.TokenLabel+";id=%01;type=private", "env")
	}); err != nil {
		t.Fatal(err)
	}
	id := mustID(t)
	out, err := forget(t, id, false, false, true)
	if err != nil {
		t.Fatalf("forget: %v\n%s", err, out)
	}
	if softhsmIDCount(t, mod, "01") != 0 || softhsmIDCount(t, mod, "02") != 2 {
		t.Fatalf("token after forget:\n%s", out)
	}
	if vault.FileExists(hp.MachineInfo) {
		t.Fatal("machine-info kept")
	}
}
