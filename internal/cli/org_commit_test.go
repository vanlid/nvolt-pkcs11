package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Plan B fix wave I2.

// --- I2: sync and machine add/rm commit the right paths in org vaults ---

// chdirProject makes the cwd a dir named project (project name detection).
func chdirProject(t *testing.T, project string) {
	t.Helper()
	d := filepath.Join(t.TempDir(), project)
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(d)
}

func TestSyncRotateOrgVaultPushes(t *testing.T) {
	f, bare := newOrgUpgradeFixture(t)
	chdirProject(t, "app")
	if out, err := captureStdout(func() error { return runSync(true, "prod", false) }); err != nil {
		t.Fatalf("sync --rotate: %v\n%s", err, out)
	}
	if st := gitRun(t, f.vaultPath, "status", "--porcelain"); st != "" {
		t.Fatalf("vault not clean after sync:\n%s", st)
	}
	if gitRun(t, bare, "rev-parse", "HEAD") != gitRun(t, f.vaultPath, "rev-parse", "HEAD") {
		t.Fatal("sync commit not pushed")
	}
	if gitRun(t, bare, "rev-list", "--count", "HEAD") != "2" {
		t.Fatal("want one sync commit on the remote")
	}
}

func TestSyncPushRejectedRollsBack(t *testing.T) {
	f, bare := newOrgUpgradeFixture(t)
	chdirProject(t, "app")
	head := gitRun(t, f.vaultPath, "rev-parse", "HEAD")
	before := snapshot(t, f.vaultPath)
	if err := os.WriteFile(filepath.Join(bare, "hooks", "pre-receive"), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := captureStdout(func() error { return runSync(true, "prod", false) }); err == nil {
		t.Fatal("want an error when the push is rejected")
	}
	if got := gitRun(t, f.vaultPath, "rev-parse", "HEAD"); got != head {
		t.Fatalf("local commit not rolled back: %s, want %s", got, head)
	}
	if st := gitRun(t, f.vaultPath, "status", "--porcelain"); st != "" {
		t.Fatalf("work tree not restored:\n%s", st)
	}
	assertUnchanged(t, "rolled-back sync", before, snapshot(t, f.vaultPath))
}

func TestMachineRmOrgVaultCommits(t *testing.T) {
	f, bare := newOrgUpgradeFixture(t)
	if out, err := withStdin(t, "yes\n", func() error { return runMachineRm([]string{f.other.ID}, false) }); err != nil {
		t.Fatalf("machine rm: %v\n%s", err, out)
	}
	if st := gitRun(t, f.vaultPath, "status", "--porcelain", "--", "machines"); st != "" {
		t.Fatalf("machines/ not committed:\n%s", st)
	}
	if ls := gitRun(t, bare, "ls-tree", "--name-only", "HEAD", "machines/"); strings.Contains(ls, f.other.ID) {
		t.Fatalf("removed machine still on the remote:\n%s", ls)
	}
	if ls := gitRun(t, bare, "ls-tree", "-r", "--name-only", "HEAD", "app/wrapped_keys/"); strings.Contains(ls, f.other.ID) {
		t.Fatalf("removed machine's project wraps still on the remote:\n%s", ls)
	}
	if st := gitRun(t, f.vaultPath, "status", "--porcelain"); st != "" {
		t.Fatalf("vault not clean after machine rm:\n%s", st)
	}
}

func TestMachineAddOrgVaultCommits(t *testing.T) {
	f, bare := newOrgUpgradeFixture(t)
	if out, err := captureStdout(func() error { return runMachineAdd("ci", machineAddSource{}) }); err != nil {
		t.Fatalf("machine add: %v\n%s", err, out)
	}
	if st := gitRun(t, f.vaultPath, "status", "--porcelain"); st != "" {
		t.Fatalf("vault not clean after machine add:\n%s", st)
	}
	if ls := gitRun(t, bare, "ls-tree", "--name-only", "HEAD", "machines/"); !strings.Contains(ls, "machines/ci-") {
		t.Fatalf("added machine not on the remote:\n%s", ls)
	}
}
