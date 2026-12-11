package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Plan B fix wave I1: push never replaces the master key of an env it
// cannot open, and --dry-run writes nothing.

func assertUnchanged(t *testing.T, what string, before, after map[string]string) {
	t.Helper()
	if len(after) != len(before) {
		t.Fatalf("%s changed the file set: %d -> %d files", what, len(before), len(after))
	}
	for p, b := range before {
		if after[p] != b {
			t.Fatalf("%s changed %s", what, p)
		}
	}
}

// --- I1: push never replaces the master key of an env it cannot open ---

func TestPushWithoutAccessToExistingEnvFails(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	if err := os.Remove(f.paths.GetWrappedKeyPath("prod", f.self.ID)); err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, f.vaultPath)
	_, err := captureStdout(func() error { return runPush("", "prod", "", []string{"NEW=1"}, false) })
	if err == nil || !strings.Contains(err.Error(), "no access to prod") {
		t.Fatalf("want a no-access refusal, got %v", err)
	}
	assertUnchanged(t, "refused push", before, snapshot(t, f.vaultPath))
}

func TestPushWithoutAccessSecretsOnlyFails(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	for _, id := range []string{f.self.ID, f.other.ID} {
		if err := os.Remove(f.paths.GetWrappedKeyPath("prod", id)); err != nil {
			t.Fatal(err)
		}
	}
	before := snapshot(t, f.vaultPath)
	if _, err := captureStdout(func() error { return runPush("", "prod", "", []string{"NEW=1"}, false) }); err == nil {
		t.Fatal("push into an env that has secrets but no wrap for this machine must fail")
	}
	assertUnchanged(t, "refused push", before, snapshot(t, f.vaultPath))
}

func TestPushDryRunWritesNothing(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	if out, err := upgrade(t, "software", false); err != nil {
		t.Fatalf("upgrade: %v\n%s", err, out)
	}
	for _, env := range []string{"prod", "fresh"} {
		before := snapshot(t, f.vaultPath)
		if out, err := captureStdout(func() error { return runPush("", env, "", []string{"NEW=1"}, true) }); err != nil {
			t.Fatalf("dry-run push %s: %v\n%s", env, err, out)
		}
		assertUnchanged(t, "dry-run push "+env, before, snapshot(t, f.vaultPath))
	}
}

// Stale wrap files of machines no longer registered do not make an env
// "existing": a fresh push still works.
func TestPushFreshEnvIgnoresUnregisteredWraps(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	stale := f.paths.GetWrappedKeyPath("staging", "gone-1")
	if err := os.MkdirAll(filepath.Dir(stale), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stale, []byte(`{"machine_id":"gone-1"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := captureStdout(func() error { return runPush("", "staging", "", []string{"S=1"}, false) }); err != nil {
		t.Fatalf("push: %v\n%s", err, out)
	}
	out, err := captureStdout(func() error { return runPull("staging", nil, false) })
	if err != nil || !strings.Contains(out, "S='1'") {
		t.Fatalf("pull staging: %v\n%s", err, out)
	}
}
