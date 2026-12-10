package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
)

// A vault deliberately deleted and re-created at the same location: the
// pinned ID refuses it until the user forgets the trust (shown, asked).
func TestVaultForgetTrustRecreatedVault(t *testing.T) {
	f := newSignedFixture(t, false)
	old := f.vaultID
	// someone deletes the vault and creates a new one here
	if err := os.RemoveAll(filepath.Join(f.projDir, ".nvolt")); err != nil {
		t.Fatal(err)
	}
	f.as(f.other)
	if out, err := f.initVault(initOpts{}); err != nil {
		t.Fatalf("re-create: %v\n%s", err, out)
	}
	f.as(f.laptop)
	if _, err := captureStdout(runVaultShow); !errors.Is(err, vaultops.ErrVaultIDMismatch) {
		t.Fatalf("re-created vault: want ErrVaultIDMismatch, got %v", err)
	}
	if _, err := withStdin(t, "n\n", func() error { return runVaultForgetTrust(false) }); !errors.Is(err, ErrAborted) {
		t.Fatalf("declined: %v", err)
	}
	if !vault.FileExists(f.trustFile()) {
		t.Fatal("trust forgotten after 'n'")
	}
	out, err := withStdin(t, "y\n", func() error { return runVaultForgetTrust(false) })
	if err != nil {
		t.Fatalf("forget-trust: %v\n%s", err, out)
	}
	if !strings.Contains(out, "Pinned vault ID:  "+sign.ShortVaultID(old)) || !strings.Contains(out, "Current vault ID: ") {
		t.Fatalf("output:\n%s", out)
	}
	if vault.FileExists(f.trustFile()) {
		t.Fatal("trust file kept")
	}
	terminal(t, true)
	if out, err := withStdin(t, "y\n", func() error { _, err := captureStdout(runVaultShow); return err }); err != nil {
		t.Fatalf("first contact again: %v\n%s", err, out)
	}
}
