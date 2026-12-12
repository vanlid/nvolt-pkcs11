package mobile

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/trust"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
)

func TestSyncPullsOptIn(t *testing.T) {
	e := setupOrg(t, true)
	mk, _, _ := e.lap.masterKey(e.lapID, "demo", "default")
	id, _ := optInRemote(t, e.url, mk)
	// the phone was unlocked before the switch
	if _, _, err := e.phone.masterKey(e.phID, "demo", "default"); err != nil {
		t.Fatal(err)
	}
	err := e.phone.Sync(e.phID)
	checkConfirmFirst(t, err)
	// pulled, but nothing used until TrustVault
	if !fileExists(filepath.Join(e.phone.repoDir(e.phID), "members", "genesis.json")) {
		t.Fatal("opt-in not pulled")
	}
	if _, _, err := e.phone.masterKey(e.phID, "demo", "default"); !errors.Is(err, errLocked) {
		t.Fatalf("keys kept after the switch: %v", err)
	}
	vs := getVaultStatus(t, e.phone, e.phID)
	if !vs.Switched || vs.Pinned || vs.VaultID != id {
		t.Fatalf("status %+v", vs)
	}
	for _, f := range []func() error{
		func() error { return e.phone.Push(e.phID, "x") },
		func() error { _, err := e.phone.SyncWithSummary(e.phID); return err },
		func() error { _, err := e.phone.ListMachines(e.phID); return err },
		func() error { _, err := e.phone.Reveal(e.phID, "demo", "default", "API_KEY"); return err },
		func() error { _, err := e.phone.RotationPending(e.phID, "demo", "default"); return err },
	} {
		checkConfirmFirst(t, f())
	}
	if err := e.phone.TrustVault(e.phID, id, e.phoneI.id); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatal(err)
	}
}

// No exported call pins a signed vault except AddRepoWithVault and
// TrustVault (Review Focus 1).
func TestNoOperationPinsImplicitly(t *testing.T) {
	e := setupSignedOrg(t)
	pi := joinPhone(t, e)
	grantPhone(t, e, pi)
	c := NewClient(t.TempDir(), "")
	id, err := c.AddRepo(e.url)
	if err != nil {
		t.Fatal(err)
	}
	calls := map[string]func() error{
		"Sync":            func() error { return c.Sync(id) },
		"SyncWithSummary": func() error { _, err := c.SyncWithSummary(id); return err },
		"Push":            func() error { return c.Push(id, "x") },
		"ListProjects":    func() error { _, err := c.ListProjects(id); return err },
		"ListEnvs":        func() error { _, err := c.ListEnvs(id, "demo"); return err },
		"ListKeys":        func() error { _, err := c.ListKeys(id, "demo", "default"); return err },
		"ListKeysStatus":  func() error { _, err := c.ListKeysStatus(id, "demo", "default"); return err },
		"ListMachines":    func() error { _, err := c.ListMachines(id); return err },
		"ListAccess":      func() error { _, err := c.ListAccess(id, "demo", "default"); return err },
		"GrantInfo":       func() error { _, err := c.GrantInfo(id, "laptop"); return err },
		"RotationPending": func() error { _, err := c.RotationPending(id, "demo", "default"); return err },
		"Unlock": func() error {
			return c.Unlock(id, "demo", "default", pi.id, pi.ck, pi.s, pi.blob)
		},
		"Join": func() error {
			_, err := c.Join(id, "m-other-1234567", "x", newP256(t), softSealer(t))
			return err
		},
		"Reveal":      func() error { _, err := c.Reveal(id, "demo", "default", "API_KEY"); return err },
		"Put":         func() error { return c.Put(id, "demo", "default", "K", "v") },
		"Delete":      func() error { return c.Delete(id, "demo", "default", "API_KEY") },
		"Grant":       func() error { return c.Grant(id, "demo", "default", "laptop") },
		"GrantSigned": func() error { return c.GrantSigned(id, "demo", "default", "laptop", true, "") },
		"Vouch":       func() error { return c.Vouch(id, "laptop", "") },
		"Rewrap":      func() error { return c.Rewrap(id, "demo", "default", "laptop") },
		"Revoke":      func() error { return c.Revoke(id, "demo", "default", `["laptop"]`, true) },
	}
	for name, f := range calls {
		err := f()
		if err == nil || !errors.Is(err, vaultops.ErrNotPinned) {
			t.Errorf("%s on an unpinned vault: %v", name, err)
		}
		if vs := getVaultStatus(t, c, id); vs.Pinned {
			t.Fatalf("%s pinned the vault", name)
		}
	}
	if _, err := c.RewriteStatus(id); err != nil {
		t.Fatal(err)
	}
	if vs := getVaultStatus(t, c, id); vs.Pinned {
		t.Fatal("RewriteStatus pinned the vault")
	}
}

func TestSyncRemembersRemoval(t *testing.T) {
	e, pi := signedWithNewbie(t)
	removeMachine(t, e, "newbie")
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatal(err)
	}
	r, _ := e.phone.findRepo(e.phID)
	tr, _, err := e.phone.loadTrust(r)
	if err != nil || len(tr.Removals) != 1 {
		t.Fatalf("removal not remembered: %v %v", tr.Removals, err)
	}
	// the laptop's history is rewritten without the removal record
	rewriteRemote(t, e.url, []string{"reset", "-q", "--hard", "HEAD~1"})
	if err := e.phone.Sync(e.phID); !errors.Is(err, errHistoryRewritten) {
		t.Fatalf("rewrite: %v", err)
	}
	s, err := e.phone.RewriteStatus(e.phID)
	if err != nil {
		t.Fatal(err)
	}
	var info rewriteInfo
	json.Unmarshal([]byte(s), &info)
	if err := e.phone.AcceptRewrite(e.phID, info.Remote); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatal(err)
	}
	if fileExists(filepath.Join(e.phone.repoDir(e.phID), "members")) {
		ents, _ := os.ReadDir(filepath.Join(e.phone.repoDir(e.phID), "members"))
		for _, en := range ents {
			b, _ := os.ReadFile(filepath.Join(e.phone.repoDir(e.phID), "members", en.Name()))
			if strings.Contains(string(b), `"removal"`) {
				t.Fatal("removal record still in the clone")
			}
		}
	}
	// newbie is still removed for this device
	vs := getVaultStatus(t, e.phone, e.phID)
	if vs.status("newbie") != statusRemoved {
		t.Fatalf("newbie %q", vs.status("newbie"))
	}
	if err := e.phone.Unlock(e.phID, "demo", "default", pi.id, pi.ck, pi.s, pi.blob); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Rewrap(e.phID, "demo", "default", "newbie"); err == nil || !strings.Contains(err.Error(), "was removed") {
		t.Fatalf("rewrap of a removed machine: %v", err)
	}
	if err := e.phone.GrantSigned(e.phID, "demo", "default", "newbie", true, ""); err == nil || !strings.Contains(err.Error(), "was removed") {
		t.Fatalf("grant of a removed machine: %v", err)
	}
}

func TestSyncForgedSecretNotUsed(t *testing.T) {
	e, _ := signedPhone(t, layoutOrg)
	forgeSecret(t, e, "API_KEY")
	addForgedMachine(t, e, "forged")
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatalf("sync of forged files: %v", err)
	}
	if _, err := e.phone.Reveal(e.phID, "demo", "default", "API_KEY"); err == nil || !strings.Contains(err.Error(), "demo/secrets/default/API_KEY.enc.json") {
		t.Fatalf("forged secret used: %v", err)
	}
	if err := e.phone.GrantSigned(e.phID, "demo", "default", "forged", true, ""); err == nil {
		t.Fatal("forged machine granted")
	}
	// the phone's own writes still work and verify on the laptop
	if err := e.phone.Put(e.phID, "demo", "default", "API_KEY", "fixed"); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Push(e.phID, "fix"); err != nil {
		t.Fatal(err)
	}
	sv, _ := laptopView(t, e)
	if v, err := sv.RevealSecret("default", "API_KEY", e.mk); err != nil || v != "fixed" {
		t.Fatalf("%q %v", v, err)
	}
}

func TestSyncEnvForkRefused(t *testing.T) {
	e, pi := signedPhone(t, layoutOrg)
	// "default" re-created with another key (no handover from the old one)
	newMK := make([]byte, 32)
	rand.Read(newMK)
	remoteCommit(t, e.url, "recreate default", func(d string) {
		os.Remove(filepath.Join(d, "demo", "keyinfo", "default.json"))
		v, _ := signedCoreVault(d, layoutOrg)
		tr := trust.New("fresh laptop")
		tr.Pin(e.vaultID)
		sv, err := vaultops.OpenSigned(v, tr)
		if err != nil {
			t.Fatal(err)
		}
		ws, err := sv.CreateEnv("default", newMK, e.lapSigner(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := vaultops.Apply(vaultops.Changes{Writes: ws}); err != nil {
			t.Fatal(err)
		}
	})
	err := e.phone.Sync(e.phID)
	if err == nil || !errors.Is(err, vaultops.ErrEnvFork) || !strings.HasPrefix(err.Error(), "signed vault: ") {
		t.Fatalf("env fork: %v", err)
	}
	if _, _, err := e.phone.masterKey(e.phID, "demo", "default"); !errors.Is(err, errLocked) {
		t.Fatalf("keys kept: %v", err)
	}
	if err := e.phone.Unlock(e.phID, "demo", "default", pi.id, pi.ck, pi.s, pi.blob); err == nil {
		t.Fatal("unlocked a forked environment")
	}
}

func TestSyncSummarySignedPaths(t *testing.T) {
	for p, want := range map[string][3]string{
		"demo/keyinfo/default.json":                {"demo", areaKeyInfo, "default"},
		"demo/rotation-pending/prod.json":          {"demo", areaPending, "prod"},
		".nvolt/.nvolt/keyinfo/default.json":       {"", areaKeyInfo, "default"},
		".nvolt/rotation-pending/default.json":     {"", areaPending, "default"},
		"demo/wrapped_keys/default/laptop.json":    {"demo", areaWrappedKeys, "default"},
		".nvolt/.nvolt/secrets/default/K.enc.json": {"", areaSecrets, "default"},
	} {
		proj, area, env, ok := vaultPath(p)
		if !ok || [3]string{proj, area, env} != want {
			t.Errorf("%s: %q %q %q %v", p, proj, area, env, ok)
		}
	}
	for _, p := range []string{"members/genesis.json", "policy.json", "machines/laptop.json", "demo/keyinfo/x", "demo/keyinfo.json"} {
		if _, _, _, ok := vaultPath(p); ok {
			t.Errorf("%s classified as an environment file", p)
		}
	}
	// a signed rotation on the remote conflicts with a local edit in that
	// environment and drops its key
	e, _ := signedPhone(t, layoutOrg)
	if err := e.phone.Put(e.phID, "demo", "default", "LOCAL", "x"); err != nil {
		t.Fatal(err)
	}
	newKey := make([]byte, 32)
	rand.Read(newKey)
	lapChanges(t, e, "rotate", func(sv *vaultops.Signed) vaultops.Changes {
		p, err := sv.PrepareRotate("default", e.mk, newKey, e.lapSigner())
		if err != nil {
			t.Fatal(err)
		}
		return vaultops.Changes{Rotations: []*vaultops.RotatePlan{p}}
	})
	if _, err := e.phone.SyncWithSummary(e.phID); !errors.Is(err, errSyncConflict) || !strings.Contains(err.Error(), "master key of default changed") {
		t.Fatalf("conflict: %v", err)
	}
	if err := e.phone.DiscardLocal(e.phID); err != nil {
		t.Fatal(err)
	}
	e.mk = newKey
	lapPut(t, e, "B", "b")
	s := syncSum(t, e.phone, e.phID)
	if s.Pulled < 1 || s.Head != "put" {
		t.Fatalf("summary %+v", s)
	}
}

func TestSyncUnsignedUnchanged(t *testing.T) {
	e := setupOrg(t, true)
	if err := e.lap.Put(e.lapID, "demo", "default", "K", "v"); err != nil {
		t.Fatal(err)
	}
	if err := e.lap.Push(e.lapID, "add K"); err != nil {
		t.Fatal(err)
	}
	s, err := e.phone.SyncWithSummary(e.phID)
	if err != nil || s != `{"pulled":1,"head":"add K","local_unpushed":0}` {
		t.Fatalf("%s %v", s, err)
	}
	if _, err := os.Stat(filepath.Join(e.phone.dataDir, "trust")); !os.IsNotExist(err) {
		t.Fatalf("trust dir: %v", err)
	}
	if _, _, err := e.phone.masterKey(e.phID, "demo", "default"); err != nil {
		t.Fatalf("unsigned sync dropped the key: %v", err)
	}
}

// A location pinned as signed that turns unsigned (genesis and marker
// deleted) is refused by Sync and the keys are dropped.
func TestSyncRefusesDowngrade(t *testing.T) {
	e, _ := signedPhone(t, layoutOrg)
	remoteCommit(t, e.url, "downgrade", func(d string) {
		os.RemoveAll(filepath.Join(d, members.Dir))
		os.Remove(filepath.Join(d, "machines", "!requires-pqvolt-signed.json"))
	})
	if err := e.phone.Sync(e.phID); !errors.Is(err, vaultops.ErrDowngrade) {
		t.Fatalf("downgrade: %v", err)
	}
	if _, _, err := e.phone.masterKey(e.phID, "demo", "default"); !errors.Is(err, errLocked) {
		t.Fatalf("keys kept: %v", err)
	}
	if _, err := e.phone.ListKeys(e.phID, "demo", "default"); !errors.Is(err, vaultops.ErrDowngrade) {
		t.Fatalf("list after downgrade: %v", err)
	}
}
