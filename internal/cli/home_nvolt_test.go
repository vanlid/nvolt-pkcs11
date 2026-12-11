package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/vault"
)

// rc2 home .nvolt finding (PC finding 3): run from $HOME, ./.nvolt is a
// config home (the resolved NVOLT_CONFIG / ~/.nvolt, or the nvolt ~/.nvolt
// while NVOLT_CONFIG points elsewhere), not a project vault. `pull -p pctest`
// there printed "Loading projects: (local), pctest" and failed on
// ~/.nvolt/.nvolt/wrapped_keys.

// homeOrgVault is the org vault fixture (project "app", this machine
// granted in default and prod) with the cwd at $HOME, whose .nvolt is the
// config home.
func homeOrgVault(t *testing.T) *upgradeFixture {
	t.Helper()
	f, _ := newOrgUpgradeFixture(t)
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(home)
	return f
}

func pullApp(t *testing.T, projects ...string) (string, error) {
	t.Helper()
	return captureStdout(func() error { return runPull("prod", projects, false) })
}

func TestHomeConfigDirIsNotLocalVault(t *testing.T) {
	t.Run("NVOLT_CONFIG is $HOME/.nvolt", func(t *testing.T) {
		homeOrgVault(t)
		home, _ := os.UserHomeDir()
		t.Setenv("NVOLT_CONFIG", filepath.Join(home, ".nvolt"))
		if p, ok := vault.FindLocalVault(); ok {
			t.Fatalf("config home taken as the local vault: %s", p)
		}
		out, err := pullApp(t, "app")
		if err != nil || !strings.Contains(out, "FOO='bar-prod'") {
			t.Fatalf("pull -p app from $HOME: %v\n%s", err, out)
		}
		if strings.Contains(out, "(local)") {
			t.Errorf("config home loaded as (local):\n%s", out)
		}
	})

	// The user's case: `pq m-yk` (NVOLT_CONFIG=~/.pq/m-yk) run from $HOME,
	// where ~/.nvolt is the nvolt config home with orgs/ and machines/.
	t.Run("default home while NVOLT_CONFIG points elsewhere", func(t *testing.T) {
		homeOrgVault(t)
		home, _ := os.UserHomeDir()
		pqHome := filepath.Join(home, ".pq", "m-yk")
		if err := os.MkdirAll(filepath.Dir(pqHome), 0o755); err != nil {
			t.Fatal(err)
		}
		// The fixture's config home becomes the pq one; ~/.nvolt is an
		// nvolt home of its own.
		if err := os.Rename(filepath.Join(home, ".nvolt"), pqHome); err != nil {
			t.Fatal(err)
		}
		t.Setenv("NVOLT_CONFIG", pqHome)
		if err := os.MkdirAll(filepath.Join(home, ".nvolt", "machines"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(home, ".nvolt", "orgs"), 0o755); err != nil {
			t.Fatal(err)
		}
		if p, ok := vault.FindLocalVault(); ok {
			t.Fatalf("~/.nvolt taken as the local vault: %s", p)
		}
		out, err := pullApp(t, "app")
		if err != nil || !strings.Contains(out, "FOO='bar-prod'") || strings.Contains(out, "(local)") {
			t.Fatalf("pull -p app from $HOME: %v\n%s", err, out)
		}
	})

	t.Run("symlinked config home", func(t *testing.T) {
		homeOrgVault(t)
		home, _ := os.UserHomeDir()
		link := filepath.Join(t.TempDir(), "cfg")
		if err := os.Symlink(filepath.Join(home, ".nvolt"), link); err != nil {
			t.Skip("no symlinks:", err)
		}
		t.Setenv("NVOLT_CONFIG", link)
		if p, ok := vault.FindLocalVault(); ok {
			t.Fatalf("config home (via symlink) taken as the local vault: %s", p)
		}
	})

	// init/join in local mode from $HOME would write the vault into the
	// config home: refused before anything is created.
	t.Run("local init from $HOME refused", func(t *testing.T) {
		homeOrgVault(t)
		hp, _ := vault.GetHomePaths()
		before := vaultFiles(t, hp.Root)
		out, err := captureStdout(func() error { return runInit("", nil, initOpts{}) })
		if err == nil || !strings.Contains(err.Error(), "configuration directory") {
			t.Fatalf("want a refusal: %v\n%s", err, out)
		}
		if after := vaultFiles(t, hp.Root); len(after) != len(before) {
			t.Errorf("init from $HOME changed the config home (%d -> %d files)", len(before), len(after))
		}
	})
}

// A local vault in a normal project directory is still the local vault; with
// -p, its failure no longer aborts loading the named project, and without -p
// the failure is reported as before (no access check is weakened).
func TestLocalVaultLayerWithNamedProject(t *testing.T) {
	newOrgUpgradeFixture(t)
	proj := t.TempDir()
	t.Chdir(proj)
	// A project vault this machine has no wrap in.
	if err := vault.InitializeVaultDirectory(filepath.Join(proj, ".nvolt")); err != nil {
		t.Fatal(err)
	}
	if p, ok := vault.FindLocalVault(); !ok || p != filepath.Join(proj, ".nvolt") {
		t.Fatalf("project vault not found as the local vault: %q %v", p, ok)
	}

	out, err := pullApp(t)
	if err == nil || !strings.Contains(err.Error(), "failed to unwrap master key for project '(local)'") {
		t.Fatalf("pull without -p must still fail on the local vault: %v\n%s", err, out)
	}

	// -p app: the named project comes from the org vault; the local
	// layer's failure is a warning, not an abort.
	out, err = pullApp(t, "app")
	if err != nil || !strings.Contains(out, "FOO='bar-prod'") {
		t.Fatalf("pull -p app with a failing local layer: %v\n%s", err, out)
	}
	if !strings.Contains(out, "Skipping the local vault") {
		t.Errorf("local layer failure not reported as skipped:\n%s", out)
	}
}
