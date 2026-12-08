package cli

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	nvcrypto "github.com/iluxav/nvolt/internal/crypto"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
	"github.com/iluxav/nvolt/pkg/types"
)

func machineRm(t *testing.T, noRotate bool, names ...string) (string, error) {
	t.Helper()
	return withStdin(t, "yes\n", func() error { return runMachineRm(names, noRotate) })
}

// addRmMachine registers an RSA machine and wraps env keys for it in envs
// (creating the env with a fresh key, wrapped for nobody else, if new).
func addRmMachine(t *testing.T, f *upgradeFixture, id string, envs ...string) {
	t.Helper()
	priv, err := nvcrypto.GenerateRSAKeypair()
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := nvcrypto.EncodePublicKeyPEM(&priv.PublicKey)
	fp, _ := nvcrypto.GenerateFingerprint(&priv.PublicKey)
	m := &types.MachineInfo{ID: id, PublicKey: string(pub), Fingerprint: fp, Hostname: id}
	if err := vault.AddMachineToVault(vault.GetVaultPaths(f.vaultPath, ""), m); err != nil {
		t.Fatal(err)
	}
	cv := vault.CoreVault(f.paths)
	for _, env := range envs {
		mk, ok := f.mk[env]
		if !ok {
			mk = make([]byte, 32)
			rand.Read(mk)
			f.mk[env] = mk
		}
		if err := cv.WrapFor(m, env, mk, f.self.ID); err != nil {
			t.Fatal(err)
		}
	}
}

func commitAll(t *testing.T, f *upgradeFixture, msg string) {
	t.Helper()
	gitRun(t, f.vaultPath, "add", "-A")
	gitRun(t, f.vaultPath, "commit", "-m", msg)
	gitRun(t, f.vaultPath, "push", "origin", "HEAD")
}

func keyInfoOf(t *testing.T, f *upgradeFixture) types.KeyInfo {
	t.Helper()
	var ki types.KeyInfo
	readJSON(t, vault.CoreVault(f.paths).KeyInfoPath(), &ki)
	return ki
}

// Several machines, one rotation per affected env, one commit, one push.
func TestMachineRmBatchRotatesOnce(t *testing.T) {
	f, bare := newOrgUpgradeFixture(t)
	addRmMachine(t, f, "other-2", "prod")
	commitAll(t, f, "add other-2")
	out, err := machineRm(t, false, "other-1", "other-2")
	if err != nil {
		t.Fatalf("rm: %v\n%s", err, out)
	}
	if st := gitRun(t, f.vaultPath, "status", "--porcelain"); st != "" {
		t.Fatalf("vault not clean:\n%s", st)
	}
	if n := gitRun(t, bare, "rev-list", "--count", "HEAD"); n != "3" {
		t.Fatalf("want one rm commit on the remote, have %s commits", n)
	}
	files := gitRun(t, bare, "ls-tree", "-r", "--name-only", "HEAD")
	for _, id := range []string{"other-1", "other-2"} {
		if strings.Contains(files, id) {
			t.Fatalf("%s still in the pushed tree:\n%s", id, files)
		}
	}
	ki := keyInfoOf(t, f)
	if ki.Version != 2 || len(ki.RotationHistory) != 1 || !strings.Contains(ki.RotationHistory[0], "envs=default,prod") {
		t.Fatalf("want exactly one rotation of both envs: %+v", ki)
	}
	for _, env := range upgradeEnvs {
		k := selfKey(t, f, env)
		if bytes.Equal(k, f.mk[env]) {
			t.Fatalf("%s not rotated", env)
		}
		if got, err := decryptFile(t, f, env, "FOO", k); err != nil || got != "bar-"+env {
			t.Fatalf("%s: %q %v", env, got, err)
		}
		if a := accessList(t, f, env); strings.Join(a, ",") != f.self.ID {
			t.Fatalf("%s access %v", env, a)
		}
	}
	if strings.Contains(files, vaultops.PendingFileName) {
		t.Fatal("rotation-pending file written by a rotating rm")
	}
}

func TestMachineRmNoRotateMarksPending(t *testing.T) {
	f, bare := newOrgUpgradeFixture(t)
	// a vault this fork manages (policy file)
	if err := model.SavePolicy(f.vaultPath, model.Policy{MinScheme: "v1"}); err != nil {
		t.Fatal(err)
	}
	commitAll(t, f, "policy")
	out, err := machineRm(t, true, "other-1")
	if err != nil {
		t.Fatalf("rm: %v\n%s", err, out)
	}
	for _, env := range upgradeEnvs {
		if !bytes.Equal(selfKey(t, f, env), f.mk[env]) {
			t.Fatalf("%s rotated despite --no-rotate", env)
		}
		if a := accessList(t, f, env); strings.Join(a, ",") != f.self.ID {
			t.Fatalf("%s access %v", env, a)
		}
	}
	var pf struct {
		Version      int                           `json:"version"`
		Environments map[string][]vaultops.Removal `json:"environments"`
	}
	if err := json.Unmarshal([]byte(gitRun(t, bare, "show", "HEAD:app/"+vaultops.PendingFileName)), &pf); err != nil {
		t.Fatal(err)
	}
	for _, env := range upgradeEnvs {
		rs := pf.Environments[env]
		if pf.Version != 1 || len(rs) != 1 || rs[0].MachineID != "other-1" || rs[0].RemovedBy != f.self.ID || rs[0].RemovedAt.IsZero() {
			t.Fatalf("pending %s: %+v", env, pf)
		}
	}
	if !strings.Contains(out, "rotation pending") {
		t.Fatalf("no pending notice:\n%s", out)
	}
	st, err := captureStdout(runStatus)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(st, "Rotation pending") || !strings.Contains(st, "app/prod") || !strings.Contains(st, "other-1") {
		t.Fatalf("status does not show the pending rotation:\n%s", st)
	}
	// rotate clears it
	if out, err := rotate(t, "app", "prod", false); err != nil {
		t.Fatalf("rotate: %v\n%s", err, out)
	}
	pend, _ := vault.CoreVault(f.paths).RotationPending()
	if len(pend) != 1 || len(pend["default"]) != 1 {
		t.Fatalf("after rotating prod: %+v", pend)
	}
	if out, err := rotate(t, "app", "default", false); err != nil {
		t.Fatalf("rotate: %v\n%s", err, out)
	}
	if files := gitRun(t, bare, "ls-tree", "-r", "--name-only", "HEAD"); strings.Contains(files, vaultops.PendingFileName) {
		t.Fatal("pending file still pushed after rotating every env")
	}
}

// Vaults this fork does not manage (upstream-only) never get the file.
func TestMachineRmNoRotateUnmanagedWarns(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	out, err := machineRm(t, true, "other-1")
	if err != nil {
		t.Fatalf("rm: %v\n%s", err, out)
	}
	if _, err := os.Stat(vault.CoreVault(f.paths).PendingPath()); !os.IsNotExist(err) {
		t.Fatalf("pending file in an unmanaged vault: %v", err)
	}
	if !strings.Contains(out, "pqvolt rotate") || !strings.Contains(out, "old master key") {
		t.Fatalf("no warning:\n%s", out)
	}
	if a := accessList(t, f, "prod"); strings.Join(a, ",") != f.self.ID {
		t.Fatalf("access %v", a)
	}
}

func TestMachineRmLocalVaultRotates(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	if out, err := machineRm(t, false, "other-1"); err != nil {
		t.Fatalf("rm: %v\n%s", err, out)
	}
	if _, err := os.Stat(vault.GetVaultPaths(f.vaultPath, "").GetMachineInfoPath("other-1")); !os.IsNotExist(err) {
		t.Fatal("machine file kept")
	}
	for _, env := range upgradeEnvs {
		if bytes.Equal(selfKey(t, f, env), f.mk[env]) {
			t.Fatalf("%s not rotated", env)
		}
	}
}

func TestMachineRmRefusalsWriteNothing(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	addRmMachine(t, f, "solo", "solo-env") // only holder of solo-env
	addRmMachine(t, f, "t1", "theirs")     // self has no access to theirs
	addRmMachine(t, f, "t2", "theirs")
	before := snapshot(t, f.vaultPath)
	for _, tc := range []struct {
		names    []string
		noRotate bool
		want     string
	}{
		{[]string{f.self.ID}, false, "current machine"},
		{[]string{f.self.ID}, true, "current machine"},
		{[]string{"solo"}, true, "no machine holding"},
		{[]string{"solo"}, false, "no machine holding"},
		{[]string{"t1", "t2"}, true, "no machine holding"},
		{[]string{"t1"}, false, "cannot rotate"},
		{[]string{"nobody"}, false, "no machine found"},
	} {
		out, err := machineRm(t, tc.noRotate, tc.names...)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("rm %v (no-rotate %v): %v (want %q)\n%s", tc.names, tc.noRotate, err, tc.want, out)
		}
	}
	after := snapshot(t, f.vaultPath)
	if len(after) != len(before) {
		t.Fatalf("file set changed %d -> %d", len(before), len(after))
	}
	for p, b := range before {
		if after[p] != b {
			t.Fatalf("changed %s", p)
		}
	}
	// "no" at the prompt aborts
	if _, err := withStdin(t, "no\n", func() error { return runMachineRm([]string{"other-1"}, false) }); !errors.Is(err, ErrAborted) {
		t.Fatalf("declined rm: want ErrAborted (non-zero exit), got %v", err)
	}
	if !vault.FileExists(vault.GetVaultPaths(f.vaultPath, "").GetMachineInfoPath("other-1")) {
		t.Fatal("aborted rm removed the machine")
	}
	// --no-rotate where this machine cannot rotate is fine
	if out, err := machineRm(t, true, "t1"); err != nil {
		t.Fatalf("rm --no-rotate t1: %v\n%s", err, out)
	}
}

// A rejected push leaves the org vault as it was: machine and wrap files
// restored, old keys, no local commit.
func TestMachineRmPushRejectedRollsBack(t *testing.T) {
	f, bare := newOrgUpgradeFixture(t)
	head := gitRun(t, f.vaultPath, "rev-parse", "HEAD")
	before := snapshot(t, f.vaultPath)
	hook := filepath.Join(bare, "hooks", "pre-receive")
	if err := os.WriteFile(hook, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := machineRm(t, false, "other-1"); err == nil {
		t.Fatal("want an error when the push is rejected")
	}
	if got := gitRun(t, f.vaultPath, "rev-parse", "HEAD"); got != head {
		t.Fatalf("local commit not rolled back")
	}
	if st := gitRun(t, f.vaultPath, "status", "--porcelain"); st != "" {
		t.Fatalf("work tree not restored:\n%s", st)
	}
	after := snapshot(t, f.vaultPath)
	if len(after) != len(before) {
		t.Fatalf("file set changed %d -> %d", len(before), len(after))
	}
	for p, b := range before {
		if after[p] != b {
			t.Fatalf("changed %s", p)
		}
	}
}

// A failing `git add` (before anything is staged) still rolls back every
// file Apply created: the reset alone would leave the new untracked
// .rotation-pending.json behind.
func TestMachineRmAddFailureRemovesNewFiles(t *testing.T) {
	f, _ := newOrgUpgradeFixture(t)
	if err := model.SavePolicy(f.vaultPath, model.Policy{MinScheme: "v1"}); err != nil {
		t.Fatal(err)
	}
	commitAll(t, f, "policy")
	head := gitRun(t, f.vaultPath, "rev-parse", "HEAD")
	before := snapshot(t, f.vaultPath)

	// A git wrapper on PATH that fails `git -C <repo> add ...`.
	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	wrapper := "#!/bin/sh\nif [ \"$1\" = \"-C\" ] && [ \"$3\" = \"add\" ]; then echo 'add refused' >&2; exit 1; fi\nexec '" + realGit + "' \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte(wrapper), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	out, err := machineRm(t, true, "other-1")
	if err == nil || !strings.Contains(err.Error(), "add") {
		t.Fatalf("want the add failure, got %v\n%s", err, out)
	}
	if strings.Contains(err.Error(), "rollback failed") {
		t.Fatalf("rollback failed: %v", err)
	}
	if got := gitRun(t, f.vaultPath, "rev-parse", "HEAD"); got != head {
		t.Fatalf("HEAD moved")
	}
	if _, err := os.Stat(filepath.Join(f.vaultPath, "app", vaultops.PendingFileName)); !os.IsNotExist(err) {
		t.Fatalf("%s left behind after rollback (stat err %v)", vaultops.PendingFileName, err)
	}
	after := snapshot(t, f.vaultPath)
	if len(after) != len(before) {
		var extra []string
		for p := range after {
			if _, ok := before[p]; !ok {
				extra = append(extra, p)
			}
		}
		t.Fatalf("file set changed %d -> %d, new: %v", len(before), len(after), extra)
	}
	for p, b := range before {
		if after[p] != b {
			t.Fatalf("changed %s", p)
		}
	}
}
