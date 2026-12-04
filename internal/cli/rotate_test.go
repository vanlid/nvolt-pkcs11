package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/types"
)

func rotate(t *testing.T, project, env string, allEnvs bool) (string, error) {
	t.Helper()
	return captureStdout(func() error { return runRotate(project, env, allEnvs) })
}

// selfKey unwraps env's master key with this machine's own keys (CLI path).
func selfKey(t *testing.T, f *upgradeFixture, env string) []byte {
	t.Helper()
	mk, err := unwrapMasterKey(f.paths, env)
	if err != nil {
		t.Fatalf("unwrap %s as self: %v", env, err)
	}
	return mk
}

func decryptFile(t *testing.T, f *upgradeFixture, env, key string, mk []byte) (string, error) {
	t.Helper()
	enc, err := vault.LoadEncryptedSecret(f.paths, env, key)
	if err != nil {
		t.Fatal(err)
	}
	return vault.DecryptSecret(mk, enc)
}

// accessList returns the machine IDs with a wrap file in env, sorted.
func accessList(t *testing.T, f *upgradeFixture, env string) []string {
	t.Helper()
	files, err := vault.ListFiles(f.paths.GetWrappedKeysEnvPath(env))
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, p := range files {
		ids = append(ids, strings.TrimSuffix(filepath.Base(p), ".json"))
	}
	sort.Strings(ids)
	return ids
}

func TestRotateReencryptsAll(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	enc, _ := vault.EncryptSecret(f.mk["prod"], "baz")
	if err := vault.SaveEncryptedSecret(f.paths, "prod", "BAR", enc); err != nil {
		t.Fatal(err)
	}
	defaultBefore := snapshot(t, f.paths.GetSecretsPath("default"), f.paths.GetWrappedKeysEnvPath("default"))

	if out, err := rotate(t, "", "prod", false); err != nil {
		t.Fatalf("rotate: %v\n%s", err, out)
	}

	newKey := selfKey(t, f, "prod")
	if bytes.Equal(newKey, f.mk["prod"]) {
		t.Fatal("master key unchanged after rotate")
	}
	for key, want := range map[string]string{"FOO": "bar-prod", "BAR": "baz"} {
		if got, err := decryptFile(t, f, "prod", key, newKey); err != nil || got != want {
			t.Fatalf("%s with new key: %q, %v (want %q)", key, got, err, want)
		}
		if _, err := decryptFile(t, f, "prod", key, f.mk["prod"]); err == nil {
			t.Fatalf("old key still opens rotated secret %s", key)
		}
	}
	// Other environments are untouched.
	after := snapshot(t, f.paths.GetSecretsPath("default"), f.paths.GetWrappedKeysEnvPath("default"))
	for p, b := range defaultBefore {
		if after[p] != b {
			t.Fatalf("rotating prod changed %s", p)
		}
	}
	// keyinfo.json records the rotation.
	var ki types.KeyInfo
	readJSON(t, f.paths.KeyInfo, &ki)
	if ki.Version != 2 || ki.LastRotated.IsZero() || len(ki.RotationHistory) != 1 || ki.KeyID == "" {
		t.Fatalf("keyinfo after first rotation: %+v", ki)
	}
	if !strings.Contains(ki.RotationHistory[0], "prod") || !strings.Contains(ki.RotationHistory[0], f.self.ID) {
		t.Fatalf("history entry %q lacks env/machine", ki.RotationHistory[0])
	}

	// --all-envs rotates every env; a second rotation bumps the version again.
	prodKey := newKey
	if out, err := rotate(t, "", "", true); err != nil {
		t.Fatalf("rotate --all-envs: %v\n%s", err, out)
	}
	for env, old := range map[string][]byte{"default": f.mk["default"], "prod": prodKey} {
		k := selfKey(t, f, env)
		if bytes.Equal(k, old) {
			t.Fatalf("%s not rotated by --all-envs", env)
		}
		if got, err := decryptFile(t, f, env, "FOO", k); err != nil || got != "bar-"+env {
			t.Fatalf("%s FOO: %q, %v", env, got, err)
		}
	}
	readJSON(t, f.paths.KeyInfo, &ki)
	if ki.Version != 3 || len(ki.RotationHistory) != 2 {
		t.Fatalf("keyinfo after second rotation: %+v", ki)
	}
	// No temp files left behind.
	for p := range snapshot(t, f.vaultPath) {
		if strings.HasSuffix(p, ".tmp") {
			t.Fatalf("temp file left: %s", p)
		}
	}
}

func TestRotateKeepsAccessList(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	if out, err := upgrade(t, "software", false); err != nil { // self gets v2 wraps
		t.Fatalf("upgrade: %v\n%s", err, out)
	}
	idle := addTestMachine(t, f, "idle-1") // registered, no access
	peer := addTestMachine(t, f, "peer-1")
	givePQ(t, f, peer)
	if _, err := vault.GrantMachineAccess(f.paths, "prod", peer.info.ID, f.mk["prod"], f.self.ID); err != nil {
		t.Fatal(err)
	}
	before := accessList(t, f, "prod")
	defaultBefore := accessList(t, f, "default")

	if out, err := rotate(t, "", "prod", false); err != nil {
		t.Fatalf("rotate: %v\n%s", err, out)
	}
	after := accessList(t, f, "prod")
	if strings.Join(after, ",") != strings.Join(before, ",") {
		t.Fatalf("access list changed: %v -> %v", before, after)
	}
	for _, id := range after {
		if id == idle.info.ID {
			t.Fatal("rotate granted access to a machine without access")
		}
	}
	if got := accessList(t, f, "default"); strings.Join(got, ",") != strings.Join(defaultBefore, ",") {
		t.Fatalf("default access changed: %v -> %v", defaultBefore, got)
	}

	newKey := selfKey(t, f, "prod")
	if got := unwrapAs(t, f, "prod", peer); !bytes.Equal(got, newKey) {
		t.Fatal("peer does not hold the new key")
	}
	// Wrap versions follow the machines: pq machines v2, other (no pq) v1.
	for id, want := range map[string]int{f.self.ID: 2, peer.info.ID: 2, f.other.ID: 1} {
		p := f.paths.GetWrappedKeyPath("prod", id)
		if got := wrapVersionOf(t, p); got != want && !(want == 1 && got == 0) {
			t.Fatalf("%s wrap version %d, want %d", id, got, want)
		}
	}
}

// Review Focus 3: one secret that does not decrypt aborts the rotation
// before any write; the old master key and its wraps stay valid.
func TestRotateAbortsOnBadSecret(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	enc, _ := vault.EncryptSecret(f.mk["prod"], "baz")
	enc.Data = enc.Data[:len(enc.Data)-4] + "AAAA" // breaks the GCM tag
	if err := vault.SaveEncryptedSecret(f.paths, "prod", "BAR", enc); err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, f.vaultPath)

	for _, all := range []bool{false, true} { // --all-envs: default is fine, prod is not
		env := "prod"
		if all {
			env = ""
		}
		out, err := rotate(t, "", env, all)
		if err == nil {
			t.Fatalf("rotate (all=%v) must fail on a corrupt secret\n%s", all, out)
		}
		if !strings.Contains(err.Error(), "BAR") {
			t.Errorf("error %q should name the bad secret", err)
		}
		after := snapshot(t, f.vaultPath)
		if len(after) != len(before) {
			t.Fatalf("file set changed (all=%v): %d -> %d files", all, len(before), len(after))
		}
		for p, b := range before {
			if after[p] != b {
				t.Fatalf("failed rotate (all=%v) changed %s", all, p)
			}
		}
	}
	for _, env := range upgradeEnvs {
		if !bytes.Equal(selfKey(t, f, env), f.mk[env]) {
			t.Fatalf("%s master key changed", env)
		}
	}
	if got, err := decryptFile(t, f, "prod", "FOO", f.mk["prod"]); err != nil || got != "bar-prod" {
		t.Fatalf("old key no longer opens FOO: %q, %v", got, err)
	}
}

func TestRotateFlags(t *testing.T) {
	newLocalUpgradeFixture(t)
	if _, err := rotate(t, "", "prod", true); err == nil {
		t.Fatal("-e together with --all-envs must be refused")
	}
	if _, err := rotate(t, "", "nope", false); err == nil {
		t.Fatal("rotating an env without access must fail")
	}
}

func TestRotateOrgVaultPushes(t *testing.T) {
	f, bare := newOrgUpgradeFixture(t)
	if out, err := rotate(t, "app", "", true); err != nil {
		t.Fatalf("rotate: %v\n%s", err, out)
	}
	if st := gitRun(t, f.vaultPath, "status", "--porcelain"); st != "" {
		t.Fatalf("vault not clean after rotate:\n%s", st)
	}
	if n := gitRun(t, bare, "rev-list", "--count", "HEAD"); n != "2" {
		t.Fatalf("want exactly one rotate commit on the remote, have %s commits", n)
	}
	var ki types.KeyInfo
	if err := json.Unmarshal([]byte(gitRun(t, bare, "show", "HEAD:app/keyinfo.json")), &ki); err != nil || ki.Version != 2 {
		t.Fatalf("pushed keyinfo: %+v, %v", ki, err)
	}
	for _, env := range upgradeEnvs {
		k := selfKey(t, f, env)
		if bytes.Equal(k, f.mk[env]) {
			t.Fatalf("%s not rotated", env)
		}
		pushed := gitRun(t, bare, "show", "HEAD:app/secrets/"+env+"/FOO.enc.json")
		var enc types.EncryptedSecret
		if err := json.Unmarshal([]byte(pushed), &enc); err != nil {
			t.Fatal(err)
		}
		if got, err := vault.DecryptSecret(k, &enc); err != nil || got != "bar-"+env {
			t.Fatalf("pushed %s secret: %q, %v", env, got, err)
		}
	}
}

// A rejected push leaves the org vault as it was: no local commit, old
// secrets and wraps, nothing pushed.
func TestRotatePushRejectedRollsBack(t *testing.T) {
	f, bare := newOrgUpgradeFixture(t)
	head := gitRun(t, f.vaultPath, "rev-parse", "HEAD")
	before := snapshot(t, f.vaultPath)
	hook := filepath.Join(bare, "hooks", "pre-receive")
	if err := os.WriteFile(hook, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := rotate(t, "app", "prod", false); err == nil {
		t.Fatal("want an error when the push is rejected")
	}
	if got := gitRun(t, f.vaultPath, "rev-parse", "HEAD"); got != head {
		t.Fatalf("local commit not rolled back: HEAD %s, want %s", got, head)
	}
	if st := gitRun(t, f.vaultPath, "status", "--porcelain"); st != "" {
		t.Fatalf("work tree not restored:\n%s", st)
	}
	after := snapshot(t, f.vaultPath)
	for p, b := range before {
		if after[p] != b {
			t.Fatalf("rolled-back rotate changed %s", p)
		}
	}
	if !bytes.Equal(selfKey(t, f, "prod"), f.mk["prod"]) {
		t.Fatal("prod master key changed after rollback")
	}
}

// sync --rotate shares the core rotation: new key, secrets re-encrypted,
// existing access kept.
func TestSyncRotateUsesCoreRotate(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	before := accessList(t, f, "prod")
	if out, err := captureStdout(func() error { return runSync(true, "prod", false) }); err != nil {
		t.Fatalf("sync --rotate: %v\n%s", err, out)
	}
	k := selfKey(t, f, "prod")
	if bytes.Equal(k, f.mk["prod"]) {
		t.Fatal("sync --rotate kept the old key")
	}
	if got, err := decryptFile(t, f, "prod", "FOO", k); err != nil || got != "bar-prod" {
		t.Fatalf("FOO after sync --rotate: %q, %v", got, err)
	}
	if got := accessList(t, f, "prod"); strings.Join(got, ",") != strings.Join(before, ",") {
		t.Fatalf("access list changed: %v -> %v", before, got)
	}
}

// Leftovers of an interrupted rotation block rotate and push (recovery
// needs them; a commit must not pick them up) until they are dealt with.
func TestRotateAndPushRefuseRotationLeftovers(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	left := f.paths.GetWrappedKeyPath("prod", f.self.ID) + ".rotate.tmp"
	if err := os.WriteFile(left, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, f.vaultPath)
	if _, err := rotate(t, "", "prod", false); err == nil || !strings.Contains(err.Error(), ".rotate.old") {
		t.Fatalf("rotate with leftovers: want refusal with recovery hint, got %v", err)
	}
	if _, err := captureStdout(func() error { return runPush("", "prod", "", []string{"NEW=1"}, false) }); err == nil || !strings.Contains(err.Error(), "interrupted") {
		t.Fatalf("push with leftovers: want refusal, got %v", err)
	}
	after := snapshot(t, f.vaultPath)
	for p, b := range before {
		if after[p] != b {
			t.Fatalf("refused command changed %s", p)
		}
	}
	if err := os.Remove(left); err != nil {
		t.Fatal(err)
	}
	if out, err := rotate(t, "", "prod", false); err != nil {
		t.Fatalf("rotate after cleanup: %v\n%s", err, out)
	}
}
