package vault

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/testhome"
)

// Review rc1 M8: a link anywhere in a project vault's .nvolt (or .nvolt
// itself) is refused; links elsewhere in the code repo are not our business.
func TestCheckVaultLinksProject(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	repo := t.TempDir()
	nv := filepath.Join(repo, NvoltDir)
	if err := os.MkdirAll(filepath.Join(nv, NvoltDir, MachinesDir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(repo, "codelink")); err != nil {
		t.Fatal(err)
	}
	if err := CheckVaultLinks(nv); err != nil {
		t.Fatalf("clean vault: %v", err)
	}
	wk := filepath.Join(nv, NvoltDir, WrappedKeysDir)
	if err := os.Symlink(t.TempDir(), wk); err != nil {
		t.Fatal(err)
	}
	err := CheckVaultLinks(nv)
	if !errors.Is(err, ErrLink) || !strings.Contains(err.Error(), ".nvolt/.nvolt/wrapped_keys") {
		t.Fatalf("link in vault: %v", err)
	}
	// .nvolt itself a link
	repo2 := t.TempDir()
	if err := os.Symlink(nv, filepath.Join(repo2, NvoltDir)); err != nil {
		t.Fatal(err)
	}
	if err := CheckVaultLinks(filepath.Join(repo2, NvoltDir)); !errors.Is(err, ErrLink) {
		t.Fatalf(".nvolt link: %v", err)
	}
	if err := CheckVaultLinks(filepath.Join(t.TempDir(), NvoltDir)); err != nil {
		t.Fatalf("absent vault: %v", err)
	}
}

func TestCheckVaultLinksOrg(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	testhome.Set(t, t.TempDir())
	hp, err := GetHomePaths()
	if err != nil {
		t.Fatal(err)
	}
	clone := filepath.Join(hp.Orgs, "o", "r")
	if err := os.MkdirAll(filepath.Join(clone, MachinesDir), 0o700); err != nil {
		t.Fatal(err)
	}
	if !IsGlobalMode(clone) {
		t.Fatal("not an org vault path")
	}
	if err := os.MkdirAll(filepath.Join(clone, ".git", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/", filepath.Join(clone, ".git", "x", "l")); err != nil {
		t.Fatal(err)
	}
	if err := CheckVaultLinks(clone); err != nil {
		t.Fatalf(".git is skipped: %v", err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(clone, "proj")); err != nil {
		t.Fatal(err)
	}
	if err := CheckVaultLinks(clone); !errors.Is(err, ErrLink) || !strings.Contains(err.Error(), "proj") {
		t.Fatalf("org link: %v", err)
	}
}
