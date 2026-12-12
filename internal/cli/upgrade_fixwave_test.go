package cli

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/keyprovider"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/types"
)

// Plan B fix wave: machine upgrade (I3 note, M1, M3).

func TestUpgradeMentionsOtherProjectVaults(t *testing.T) {
	newLocalUpgradeFixture(t)
	out, err := upgrade(t, "software", false)
	if err != nil {
		t.Fatalf("upgrade: %v\n%s", err, out)
	}
	if !strings.Contains(out, "other directories") {
		t.Fatalf("success output should mention project vaults in other directories:\n%s", out)
	}
}

// --- M1: the locked-keychain error survives the upgrade's wrapping ---

type lockedSealer struct{}

func (lockedSealer) Name() string                  { return keyprovider.SealerSoftware }
func (lockedSealer) Seal([]byte) ([]byte, error)   { return nil, keyprovider.ErrKeychainLocked }
func (lockedSealer) Unseal([]byte) ([]byte, error) { return nil, keyprovider.ErrKeychainLocked }

func TestUpgradeKeepsKeychainLockedError(t *testing.T) {
	newLocalUpgradeFixture(t)
	if out, err := upgrade(t, "software", false); err != nil {
		t.Fatalf("upgrade: %v\n%s", err, out)
	}
	old := sealerFor
	sealerFor = func(string, *types.KeySource) (seal.Sealer, error) { return lockedSealer{}, nil }
	t.Cleanup(func() { sealerFor = old })
	_, err := upgrade(t, "auto", false)
	if !errors.Is(err, keyprovider.ErrKeychainLocked) {
		t.Fatalf("want an error wrapping ErrKeychainLocked, got %v", err)
	}
	if userError(err) != keyprovider.ErrKeychainLocked {
		t.Fatalf("userError = %v", userError(err))
	}
}

// --- M3: a failed --force run keeps the new seed as <id>.sealed.new ---

func TestUpgradeForceNothingPublishedKeepsNewSeed(t *testing.T) {
	f, bare := newOrgUpgradeFixture(t)
	if out, err := upgrade(t, "auto", false); err != nil {
		t.Fatalf("upgrade: %v\n%s", err, out)
	}
	sp, _ := keyprovider.SealedPath(f.self.ID)
	oldBlob, _ := os.ReadFile(sp)
	if err := os.WriteFile(filepath.Join(bare, "hooks", "pre-receive"), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	_, err := upgrade(t, "auto", true)
	if err == nil || !strings.Contains(err.Error(), ".sealed.new") {
		t.Fatalf("want an error naming the kept .sealed.new, got %v", err)
	}
	if b, _ := os.ReadFile(sp); string(b) != string(oldBlob) {
		t.Fatal("old sealed seed not restored")
	}
	if vault.FileExists(sp + ".prev") {
		t.Fatal(".prev must be gone after the old seed was restored")
	}
	st, err := os.Stat(sp + ".new")
	if err != nil {
		t.Fatalf("new seed not kept: %v", err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != seal.FileMode {
		t.Fatalf(".sealed.new mode %v", st.Mode().Perm())
	}
	newBlob, _ := os.ReadFile(sp + ".new")
	s, _ := keyprovider.SealerFor(f.self.ID, &types.KeySource{PQSealer: keyprovider.SealerSoftware})
	seed, err := seal.UnsealSeed(s, newBlob)
	if err != nil {
		t.Fatal(err)
	}
	_, ek, _ := hybrid.NewMLKEMKeyFromSeed(seed)
	if hybrid.Fingerprint(ek) == vaultMachine(t, f, f.self.ID).PQ.Fingerprint {
		t.Fatal(".sealed.new holds the old key")
	}
	// A further --force refuses while .sealed.new is unresolved.
	if _, err := upgrade(t, "auto", true); err == nil || !strings.Contains(err.Error(), ".sealed.new") {
		t.Fatalf("--force with a pending .sealed.new must refuse, got %v", err)
	}
	// A plain run is still a no-op on the old key.
	if out, err := upgrade(t, "auto", false); err != nil || !strings.Contains(out, "already upgraded") {
		t.Fatalf("plain run after failed --force: %v\n%s", err, out)
	}
}
