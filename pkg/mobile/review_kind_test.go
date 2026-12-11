package mobile

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/trust"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
)

// Review 25.4 C-H2: a pinned signed org vault whose remote adds a root
// .nvolt/ (or a signed project vault whose .nvolt/ is replaced by an org
// layout) must not read as a different, unsigned vault.
func TestKindFlipOfPinnedVaultRefused(t *testing.T) {
	e := setupSignedOrg(t)
	if !getVaultStatus(t, e.phone, e.phID).Pinned {
		t.Fatal("not pinned")
	}
	remoteCommit(t, e.url, "flip", func(d string) {
		seedVault(t, d, true, e.lapM) // an unsigned project vault in .nvolt/.nvolt
	})
	if err := e.phone.Sync(e.phID); !errors.Is(err, errKindChanged) {
		t.Fatalf("sync after the flip: %v", err)
	}
	if _, err := e.phone.VaultStatus(e.phID); !errors.Is(err, errKindChanged) {
		t.Fatalf("status after the flip: %v", err)
	}
	if out, err := e.phone.ListEnvs(e.phID, ""); err == nil {
		t.Fatalf("envs read from the flipped layout: %s", out)
	}
}

func TestKindFlipOfPinnedProjectVaultRefused(t *testing.T) {
	e := setupSignedProject(t, true)
	if !getVaultStatus(t, e.phone, e.phID).Pinned {
		t.Fatal("not pinned")
	}
	remoteCommit(t, e.url, "flip", func(d string) {
		os.RemoveAll(filepath.Join(d, ".nvolt"))
		seedVault(t, d, false, e.lapM)
	})
	// refused as a downgrade at the recorded (project) location, or as a
	// layout change
	if err := e.phone.Sync(e.phID); !errors.Is(err, errKindChanged) && !errors.Is(err, vaultops.ErrDowngrade) {
		t.Fatalf("sync after the flip: %v", err)
	}
}

// An unsigned, never pinned repo keeps following its clone's layout.
func TestKindFlipUnpinnedFollows(t *testing.T) {
	e := setupOrg(t, false)
	_, lm := laptop(t)
	remoteCommit(t, e.url, "flip", func(d string) {
		seedVault(t, d, true, lm)
	})
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.phone.ListEnvs(e.phID, ""); err != nil {
		t.Fatal(err)
	}
}

// Review 25.4 C-M3: two Clients on one data directory share one lock.
func TestClientsShareDataDirLock(t *testing.T) {
	dir := t.TempDir()
	a, b := NewClient(dir, ""), NewClient(dir+"/", "")
	if a.mu != b.mu {
		t.Fatal("two clients on one data dir have separate locks")
	}
	if c := NewClient(t.TempDir(), ""); c.mu == a.mu {
		t.Fatal("another data dir shares the lock")
	}
	var wg sync.WaitGroup
	for _, c := range []*Client{a, b} {
		wg.Add(1)
		go func(c *Client) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				c.ListRepos()
			}
		}(c)
	}
	wg.Wait()
}

// Review 25.4 A6: a pin made under the old spelling of a GitHub remote
// (owner/repo case kept) moves to the normalised location.
func TestTrustPinMovesFromLegacyLocation(t *testing.T) {
	e := setupSignedOrg(t)
	r, err := e.phone.findRepo(e.phID)
	if err != nil {
		t.Fatal(err)
	}
	cur := e.phone.trustPath(e.phone.trustLocation(r))
	legacy := trust.LegacyLocationKeys(r.URL, "", e.phone.repoDir(r.ID))
	if len(legacy) == 0 {
		t.Fatal("no legacy location")
	}
	if err := os.Rename(cur, e.phone.trustPath(legacy[len(legacy)-1])); err != nil {
		t.Fatal(err)
	}
	if !getVaultStatus(t, e.phone, e.phID).Pinned {
		t.Fatal("pin not found under the legacy location")
	}
	if _, err := os.Stat(cur); err != nil {
		t.Fatal("pin not moved")
	}
}

// Review 25.4 D-M1: removing a machine without rotation in an unsigned vault
// needs this device's keys (one biometric prompt), like Revoke.
func TestRemoveMachineNoRotateNeedsDeviceKeys(t *testing.T) {
	e, _ := setupRemove(t)
	pi := e.phoneI
	if err := e.phone.RemoveMachine(e.phID, "x1", pi.id, false, nil, nil, pi.blob); err == nil {
		t.Fatal("removed without the device keys")
	}
	if _, err := os.Stat(filepath.Join(e.phone.repoDir(e.phID), "machines", "x1.json")); err != nil {
		t.Fatal("record removed")
	}
	var unseals atomic.Int32
	if err := e.phone.RemoveMachine(e.phID, "x1", pi.id, false, pi.ck, countingSealer{pi.s, &unseals}, pi.blob); err != nil {
		t.Fatal(err)
	}
	if unseals.Load() != 1 {
		t.Fatalf("%d unseals, want 1", unseals.Load())
	}
}

// Review 25.4 C-N5: format characters (bidi overrides, zero-width) are
// dropped from a remote commit subject.
func TestCommitSubjectDropsFormatChars(t *testing.T) {
	if got := commitSubject("fix ‮gnp.exe​ done"); got != "fix gnp.exe done" {
		t.Fatalf("%q", got)
	}
}
