package cli

import (
	"os"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/testhome"
	"github.com/iluxav/nvolt/internal/vault"
)

// Plan B fix wave M5.

// --- M5: machine names cannot escape their directories ---

func TestMachineInitRejectsBadNames(t *testing.T) {
	testhome.Set(t, t.TempDir())
	t.Setenv("NVOLT_CONFIG", "")
	hp, _ := vault.GetHomePaths()
	for _, name := range []string{"../evil", "a/b", `a\b`, "..", "a..b", "bad\x01name", "tab\tname"} {
		for _, kt := range []string{"rsa", "p256"} {
			err := runMachineInit(kt, kt == "p256", name)
			if err == nil || !strings.Contains(err.Error(), "machine name") {
				t.Fatalf("%s %q: want a machine name error, got %v", kt, name, err)
			}
		}
		if _, err := vault.InitializeMachine(name); err == nil {
			t.Fatalf("InitializeMachine(%q) must fail", name)
		}
		if _, err := captureStdout(func() error { return runMachineAdd(name, machineAddSource{}) }); err == nil {
			t.Fatalf("machine add %q must fail", name)
		}
	}
	if _, err := os.Stat(hp.Root); !os.IsNotExist(err) {
		t.Fatalf("rejected names must not create %s (%v)", hp.Root, err)
	}
	if err := vault.ValidateMachineName("good-name_1.x"); err != nil {
		t.Fatalf("valid name refused: %v", err)
	}
}
