package trust

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/sign"
)

// Review 25.4 A6 / B-M4: spellings of one remote give one location.
func TestLocationKeyNormalised(t *testing.T) {
	want := "remote:github.com/acme/vault"
	for _, u := range []string{
		"https://github.com/Acme/Vault",
		"https://github.com:443/acme/vault.git",
		"ssh://git@github.com:22/acme/vault.git",
		"ssh://git@GitHub.com:22/ACME/vault",
		"github.com:acme/vault.git",
		"git@github.com:Acme/Vault.git",
	} {
		if got := LocationKey(u, "", "/x"); got != want {
			t.Errorf("%s: %s", u, got)
		}
	}
	// other hosts keep the path's case and a non-default port
	if got := LocationKey("https://git.example.com:8443/Team/Vault.git", "", "/x"); got != "remote:git.example.com:8443/Team/Vault" {
		t.Fatal(got)
	}
	if got := LocationKey("https://git.example.com:443/Team/Vault.git", "", "/x"); got != "remote:git.example.com/Team/Vault" {
		t.Fatal(got)
	}
	if got := LocationKey("file:///srv/git/vault.git", "", "/x"); got != LocationKey("/srv/git/vault.git", "", "/x") {
		t.Fatal(got)
	}
	// a Windows path is not an scp-like remote
	if got := LocationKey(`C:\repos\vault.git`, "", "/x"); got == "remote:c/repos" {
		t.Fatal(got)
	}
}

func TestLegacyLocationKeys(t *testing.T) {
	old := LegacyLocationKeys("https://github.com/Acme/Vault", ".nvolt", "/p")
	if len(old) != 2 || old[0] != "remote:github.com/Acme/Vault#.nvolt" || old[1] != "path:/p#.nvolt" {
		t.Fatalf("%v", old)
	}
	if old := LegacyLocationKeys("https://github.com/acme/vault", "svc-b/.nvolt", "/p"); len(old) != 2 || old[0] != "remote:github.com/acme/vault#.nvolt" {
		t.Fatalf("%v", old)
	}
	if old := LegacyLocationKeys("", ".nvolt", "/p"); len(old) != 0 {
		t.Fatalf("%v", old)
	}
}

// A pin under a legacy location moves to the new one when it names the
// vault on disk; a legacy pin of another vault is left alone; a legacy pin
// of a vault that shows no genesis is returned (the downgrade check refuses).
func TestLoadMigrating(t *testing.T) {
	dir := t.TempDir()
	id := sign.VaultID(key(t).Public())
	other := sign.VaultID(key(t).Public())
	path := func(loc string) string { return filepath.Join(dir, FileName(loc)) }
	legacy := "path:/p#.nvolt"
	s := New(legacy)
	s.Pin(id)
	if err := s.Save(path(legacy)); err != nil {
		t.Fatal(err)
	}
	loc := "remote:github.com/acme/app#.nvolt"
	// another vault's genesis: not migrated
	got, err := LoadMigrating(path(loc), loc, []string{legacy}, path, other)
	if err != nil || got.Pinned() != "" {
		t.Fatalf("%v %v", got.Pinned(), err)
	}
	// no genesis: the legacy pin is returned, not moved
	got, err = LoadMigrating(path(loc), loc, []string{legacy}, path, "")
	if err != nil || got.Pinned() != id {
		t.Fatalf("%v %v", got.Pinned(), err)
	}
	if _, err := os.Stat(path(loc)); err == nil {
		t.Fatal("moved without a genesis")
	}
	// this vault: moved
	got, err = LoadMigrating(path(loc), loc, []string{legacy}, path, id)
	if err != nil || got.Pinned() != id || got.Location != loc {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := os.Stat(path(loc)); err != nil {
		t.Fatal("not saved at the new location")
	}
	if _, err := os.Stat(path(legacy)); err == nil {
		t.Fatal("legacy file kept")
	}
}
