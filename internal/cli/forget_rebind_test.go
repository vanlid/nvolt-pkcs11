package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/keyprovider"
	"github.com/iluxav/nvolt/internal/sshtest"
	"github.com/iluxav/nvolt/internal/vault"
)

// rc2 item 26 with a real rebind: a PEM machine whose key is also the
// user's SSH key is rebound to the SSH key file (--privkey, referenced in
// place). Rebind offers the leftover private_key.pem to `machine forget
// --retired` (no terminal: prints the command); forget deletes the PEM copy
// and never touches the SSH key file; the machine keeps working.
func TestForgetRetiredAfterRebindToKeyFile(t *testing.T) {
	noKeychain(t)
	hp := freshHome(t)
	t.Chdir(t.TempDir())
	if _, err := vault.InitializeMachine("rbf"); err != nil {
		t.Fatal(err)
	}
	priv, err := vault.LoadPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	seed := sealSoftwareSeed(t)
	sshPath := filepath.Join(t.TempDir(), "id_rsa")
	if err := os.WriteFile(sshPath, sshtest.Marshal(t, priv, "pw"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := sshtest.Snapshot(t, sshPath)
	answerPassphrase(t, "pw")
	terminal(t, false)

	out, err := rebindSoftwareTo(sshPath)
	if err != nil {
		t.Fatalf("rebind: %v\n%s", err, out)
	}
	if !strings.Contains(out, "pqvolt machine forget --retired") {
		t.Fatalf("rebind does not offer machine forget:\n%s", out)
	}
	out, err = forget(t, "", true, false, true)
	if err != nil {
		t.Fatalf("forget --retired: %v\n%s", err, out)
	}
	if !vault.IsKeyRefGuard(hp.PrivateKey) {
		t.Fatalf("the PEM copy is not replaced by the key file guard:\n%s", out)
	}
	sshtest.AssertUntouched(t, sshPath, before)
	keyprovider.ResetKeyFileCache()
	answerPassphrase(t, "pw")
	if got := currentSeed(t); !bytes.Equal(got, seed) {
		t.Fatal("seed changed")
	}
	if _, _, err := keyprovider.LoadClassicalKey(); err != nil {
		t.Fatalf("classical key after forget --retired: %v", err)
	}
	// A full forget of the identity removes only pqvolt's guard; the SSH key stays.
	out, err = forget(t, mustID(t), false, false, true)
	if err != nil {
		t.Fatalf("forget: %v\n%s", err, out)
	}
	sshtest.AssertUntouched(t, sshPath, before)
	if vault.FileExists(hp.PrivateKey) || vault.FileExists(hp.MachineInfo) {
		t.Fatalf("guard / machine-info left:\n%s", out)
	}
}

func mustID(t *testing.T) string {
	t.Helper()
	mi, err := vault.LoadMachineInfo()
	if err != nil {
		t.Fatal(err)
	}
	return mi.ID
}

// machine rm offers `machine forget` for a removed machine whose key
// material is still on this computer (an old identity of it); never deletes.
func TestMachineRmOffersForget(t *testing.T) {
	noKeychain(t)
	terminal(t, false)
	f := newLocalUpgradeFixture(t)
	sealed := writeSealed(t, f.other.ID, "")
	out, err := machineRm(t, false, f.other.ID)
	if err != nil {
		t.Fatalf("rm: %v\n%s", err, out)
	}
	if !strings.Contains(out, "pqvolt machine forget "+f.other.ID) {
		t.Fatalf("no forget offer:\n%s", out)
	}
	if !vault.FileExists(sealed) {
		t.Fatal("machine rm deleted local key material by itself")
	}
}
