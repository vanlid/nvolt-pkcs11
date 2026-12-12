package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
)

// Review 25.4 B-M3: two project vaults in one repository get two stores.
func TestProjectVaultLocationPerDirectory(t *testing.T) {
	d := t.TempDir()
	gitRun(t, d, "init", "-q")
	gitRun(t, d, "remote", "add", "origin", "git@github.com:org/mono.git")
	var locs []string
	for _, sub := range []string{"", "svc-a", "svc-b", "svc-b/inner"} {
		p := filepath.Join(d, sub, ".nvolt")
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		loc, err := vaultLocation(p)
		if err != nil {
			t.Fatal(err)
		}
		locs = append(locs, loc)
	}
	want := []string{"remote:github.com/org/mono#.nvolt", "remote:github.com/org/mono#svc-a/.nvolt",
		"remote:github.com/org/mono#svc-b/.nvolt", "remote:github.com/org/mono#svc-b/inner/.nvolt"}
	for i := range want {
		if locs[i] != want[i] {
			t.Errorf("%d: %s, want %s", i, locs[i], want[i])
		}
	}
}

// Review 25.4 B-M4: a project vault pinned before its repository got a
// remote keeps its pin when the remote is added (moved to the new location),
// and stripping the signed files then is still refused as a downgrade.
func TestPinSurvivesRemoteAdded(t *testing.T) {
	f := newSignedFixture(t, false)
	before, err := vaultLocation(f.vaultPath())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(before, "path:") {
		t.Skipf("fixture already has a remote: %s", before)
	}
	repo := filepath.Dir(f.vaultPath())
	if _, err := os.Stat(filepath.Join(repo, ".git")); err != nil {
		gitRun(t, repo, "init", "-q")
	}
	gitRun(t, repo, "remote", "add", "origin", "https://github.com/Acme/App")
	after, _ := vaultLocation(f.vaultPath())
	if after == before || !strings.HasPrefix(after, "remote:github.com/acme/app") {
		t.Fatalf("location %s -> %s", before, after)
	}
	tr, _, err := loadTrust(f.vaultPath())
	if err != nil || tr.Pinned() != f.vaultID {
		t.Fatalf("pin lost after adding a remote: %q %v", tr.Pinned(), err)
	}
	// strip the signed files: refused (the moved pin applies)
	root := f.root()
	os.RemoveAll(filepath.Join(root, members.Dir))
	os.Remove(filepath.Join(root, "machines", model.SignedMarkerFileName))
	if err := checkDowngrade(f.vaultPath()); !errors.Is(err, vaultops.ErrDowngrade) {
		t.Fatalf("downgrade after the location change: %v", err)
	}
}

// Review 25.4 B-L2: --vault-id is compared also when this machine already
// pinned the vault.
func TestVaultIDFlagComparedWhenPinned(t *testing.T) {
	f := newSignedFixture(t, false)
	if _, err := openSignedWith(f.vaultPath(), "", f.vaultID); err != nil {
		t.Fatal(err)
	}
	other := "pqv1-" + strings.Repeat("a", len(f.vaultID)-len("pqv1-"))
	if _, err := openSignedWith(f.vaultPath(), "", other); !errors.Is(err, members.ErrVaultIDMismatch) {
		t.Fatalf("other --vault-id on a pinned vault: %v", err)
	}
}
