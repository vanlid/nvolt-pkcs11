//go:build pkcs11

package keyprovider

import (
	"os"
	"os/exec"
	"testing"

	"github.com/iluxav/nvolt/internal/hsmtest"
	"github.com/iluxav/nvolt/internal/testhome"
)

// TestLoginKeepsPKCS11PINForSharedFIDO2: a PKCS#11 login that the token
// accepted keeps the PIN in memory for the shared PIV/FIDO2 PIN setting
// (rc2 UX3-a), for this process only: ForgetFIDO2PIN (end of the command)
// wipes it. Runs in a child process like the other SoftHSM tests.
func TestLoginKeepsPKCS11PINForSharedFIDO2(t *testing.T) {
	if os.Getenv("NVOLT_SHAREDPIN_CHILD") != "1" {
		hsmtest.Provision(t)
		cmd := exec.Command(os.Args[0], "-test.run", "^TestLoginKeepsPKCS11PINForSharedFIDO2$", "-test.v")
		cmd.Env = append(os.Environ(), "NVOLT_SHAREDPIN_CHILD=1")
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
	defer ForgetFIDO2PIN()

	ForgetFIDO2PIN()
	src, _, err := Enroll(mod, "pkcs11:token="+hsmtest.TokenLabel+";id=%01;type=private", "env",
		func() (string, error) { return hsmtest.PIN, nil })
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	if got := processPKCS11PIN.get(); string(got) != hsmtest.PIN {
		t.Fatalf("after login the kept PIN is %q", got)
	}
	ForgetFIDO2PIN()
	if processPKCS11PIN.get() != nil {
		t.Fatal("PIN kept after ForgetFIDO2PIN")
	}
	_, release, err := acquireToken(&src)
	if err != nil {
		t.Fatalf("acquireToken: %v", err)
	}
	defer func() { _ = release() }()
	if got := processPKCS11PIN.get(); string(got) != hsmtest.PIN {
		t.Fatalf("after the runtime login the kept PIN is %q", got)
	}
}
