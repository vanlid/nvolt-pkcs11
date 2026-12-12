package mobile

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// V15: RemoveRepo drops everything this device keeps for one repo (clone,
// repos.json entry, trust store, signing-seed copy, unlocked keys) and
// nothing of the other repos.
func TestRemoveRepoDropsEverythingOfThatRepo(t *testing.T) {
	e, pi := signedPhone(t, layoutOrg)
	// a second repo on the same device stays
	_, lm := laptop(t)
	other, err := e.phone.AddRepo(newRemote(t, "other", func(d string) { seedVault(t, d, false, lm) }))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(e.phone.sigPath(e.phID, pi.id)); err != nil {
		t.Fatalf("no signing-seed copy before: %v", err)
	}
	r, err := e.phone.findRepo(e.phID)
	if err != nil {
		t.Fatal(err)
	}
	tp := e.phone.trustPath(e.phone.trustLocation(r))
	if _, err := os.Stat(tp); err != nil {
		t.Fatalf("no trust store before: %v", err)
	}
	if _, err := e.phone.signerFor(e.phID, "demo", "default"); err != nil {
		t.Fatalf("not unlocked before: %v", err)
	}

	if err := e.phone.RemoveRepo(e.phID); err != nil {
		t.Fatal(err)
	}
	list, err := e.phone.ListRepos()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(list, `"`+e.phID+`"`) || !strings.Contains(list, `"`+other+`"`) {
		t.Fatalf("ListRepos after remove: %s", list)
	}
	for _, p := range []string{e.phone.repoDir(e.phID), tp, filepath.Join(e.phone.dataDir, sigDirName, e.phID)} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s still there (%v)", p, err)
		}
	}
	e.phone.keysMu.Lock()
	n := len(e.phone.keys)
	e.phone.keysMu.Unlock()
	if n != 0 {
		t.Errorf("%d unlocked keys left", n)
	}
	if _, err := os.Stat(e.phone.repoDir(other)); err != nil {
		t.Errorf("the other repo's clone: %v", err)
	}
	if _, err := e.phone.ListEnvs(other, "demo"); err != nil {
		t.Errorf("the other repo: %v", err)
	}
	// unknown now
	if err := e.phone.RemoveRepo(e.phID); err == nil || !strings.Contains(err.Error(), "unknown repo") {
		t.Fatalf("second remove: %v", err)
	}
	// adding it again is first contact: the vault ID is asked again
	id, err := e.phone.AddRepo(e.url)
	if err != nil || id != e.phID {
		t.Fatalf("re-add: %q %v", id, err)
	}
	if vs := getVaultStatus(t, e.phone, id); vs.Pinned || vs.VaultID != e.vaultID {
		t.Fatalf("re-added: %+v", vs)
	}
}

// The way out the "vault layout changed" error names: remove the repo and
// add it again.
func TestRemoveRepoIsTheWayOutOfALayoutChange(t *testing.T) {
	e := setupSignedOrg(t)
	remoteCommit(t, e.url, "flip", func(d string) {
		seedVault(t, d, true, e.lapM)
	})
	if err := e.phone.Sync(e.phID); !errors.Is(err, errKindChanged) {
		t.Fatalf("sync after the flip: %v", err)
	}
	if err := e.phone.RemoveRepo(e.phID); err != nil {
		t.Fatal(err)
	}
	id, err := e.phone.AddRepo(e.url)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Sync(id); err != nil {
		t.Fatalf("sync after re-add: %v", err)
	}
	if out, err := e.phone.ListRepos(); err != nil || !strings.Contains(out, `"kind":"project"`) {
		t.Fatalf("%s %v", out, err)
	}
}

// A clone holding a symbolic link is removed without following the link.
func TestRemoveRepoDoesNotFollowLinks(t *testing.T) {
	e := setupOrg(t, false)
	outside := t.TempDir()
	keep := filepath.Join(outside, "keep.txt")
	if err := os.WriteFile(keep, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(e.phone.repoDir(e.phID), "link")); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.RemoveRepo(e.phID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatalf("followed the link: %v", err)
	}
}
