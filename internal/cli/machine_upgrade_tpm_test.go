//go:build pkcs11

package cli

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/iluxav/nvolt/internal/hsmtest"
	"github.com/iluxav/nvolt/internal/keyprovider"
	"github.com/iluxav/nvolt/internal/testhome"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/seal"
)

// TestUpgradeTPMSealerOnToken drives `nvolt machine upgrade --sealer tpm` on
// a PKCS#11 (SoftHSM) machine end to end: the tpm sealer opens the token
// session first, the RSA decrypter (preflight) then shares it, the seed is
// sealed on the token, and the pull path (classical key + lazy PQ key, in
// that order) opens the v2 wraps. A re-run is a no-op.
//
// Runs in a child process: SoftHSM state is unreliable across repeated
// C_Initialize/C_Finalize in one process (see keyprovider's round-trip test).
func TestUpgradeTPMSealerOnToken(t *testing.T) {
	if os.Getenv("NVOLT_TPM_UPGRADE_CHILD") != "1" {
		hsmtest.Provision(t)
		cmd := exec.Command(os.Args[0], "-test.run", "^TestUpgradeTPMSealerOnToken$", "-test.v")
		cmd.Env = append(os.Environ(), "NVOLT_TPM_UPGRADE_CHILD=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("child process failed: %v\n%s", err, out)
		}
		return
	}
	mod := os.Getenv("NVOLT_TEST_PKCS11_MODULE")
	if mod == "" {
		t.Skip("set NVOLT_TEST_PKCS11_MODULE to run")
	}
	testhome.Set(t, t.TempDir())
	t.Setenv("NVOLT_CONFIG", "")
	t.Setenv("NVOLT_PKCS11_PIN", hsmtest.PIN)
	if _, err := captureStdout(func() error { return enrollPKCS11Machine(mod, wantURI, "env") }); err != nil {
		t.Fatalf("enroll: %v", err)
	}
	self, err := vault.LoadMachineInfo()
	if err != nil {
		t.Fatal(err)
	}
	f := &upgradeFixture{self: self}
	dir := t.TempDir()
	t.Chdir(dir)
	f.vaultPath = filepath.Join(dir, ".nvolt")
	if err := vault.InitializeVaultDirectory(f.vaultPath); err != nil {
		t.Fatal(err)
	}
	populateVault(t, f, "")

	if out, err := upgrade(t, keyprovider.SealerTPM, false); err != nil {
		t.Fatalf("upgrade --sealer tpm: %v\n%s", err, out)
	}
	home, err := vault.LoadMachineInfo()
	if err != nil {
		t.Fatal(err)
	}
	if home.KeySource == nil || home.KeySource.PQSealer != keyprovider.SealerTPM || home.PQ == nil {
		t.Fatalf("machine-info after upgrade: %+v %+v", home.KeySource, home.PQ)
	}
	sp, _ := keyprovider.SealedPath(self.ID)
	blob, err := os.ReadFile(sp)
	if err != nil {
		t.Fatal(err)
	}
	if name, _, err := seal.DecodeBlob(blob); err != nil || name != keyprovider.SealerTPM {
		t.Fatalf("sealed blob sealer %q, %v", name, err)
	}

	// pull path: classical key first, then the lazy PQ key on the same token.
	ck, closeDec, err := loadClassicalKey()
	if err != nil {
		t.Fatal(err)
	}
	pq, err := loadPQKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, env := range upgradeEnvs {
		if v := wrapVersionOf(t, f.paths.GetWrappedKeyPath(env, self.ID)); v != 2 {
			t.Fatalf("%s: wrap version %d, want 2", env, v)
		}
		got, err := vault.UnwrapMasterKey(f.paths, env, ck, pq)
		if err != nil || !bytes.Equal(got, f.mk[env]) {
			t.Fatalf("%s: unwrap after upgrade: %v", env, err)
		}
	}
	if err := closeDec(); err != nil {
		t.Fatal(err)
	}

	if out, err := upgrade(t, "", false); err != nil {
		t.Fatalf("re-run: %v\n%s", err, out)
	}
}
