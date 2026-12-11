package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	nvcrypto "github.com/iluxav/nvolt/internal/crypto"
	"github.com/iluxav/nvolt/internal/testhome"
	"github.com/iluxav/nvolt/internal/ui"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/types"
)

// rc2 join naming UX (PC finding 1, Item 29.1): `join --pkcs11` printed
// "Machine m-<new> is now backed by the on-card key" and saved that new
// local identity BEFORE it checked whether the vault already lists the key;
// a refused adoption (touch timed out) then left the new identity behind.
// These drive settleIdentity through initLocalModeFor/initGlobalMode with a
// pending (staged, unsaved) enrollment, as `join --pkcs11` builds it, so no
// token is needed; the SoftHSM end-to-end variant is in
// join_naming_softhsm_test.go.

const backedLine = "is now backed by the on-card key"

// pendingFor is a fresh enrollment of the key pubPEM in the current (empty)
// home, announcing itself like stagePKCS11Machine does.
func pendingFor(t *testing.T, pubPEM, fp string) *pendingMachine {
	t.Helper()
	hp, err := vault.GetHomePaths()
	if err != nil {
		t.Fatal(err)
	}
	p := newPendingMachine(hp, &types.MachineInfo{
		PublicKey:   pubPEM,
		Fingerprint: fp,
		Hostname:    "newpc",
		Description: "Machine: newpc",
		KeySource:   &types.KeySource{Source: pkcs11Name},
	})
	p.announce = func(mi *types.MachineInfo) { ui.Success("Machine %s %s", mi.ID, backedLine) }
	return p
}

// emptyHome switches to a new, empty home (not created yet, as on a new
// computer) and returns its root.
func emptyHome(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	testhome.Set(t, dir)
	stdinIsTerminalForTest(t, false)
	return dir
}

func stdinIsTerminalForTest(t *testing.T, on bool) {
	old := stdinIsTerminal
	stdinIsTerminal = func() bool { return on }
	t.Cleanup(func() { stdinIsTerminal = old })
}

// assertDirEmpty fails when dir holds anything.
func assertDirEmpty(t *testing.T, dir string) {
	t.Helper()
	_ = filepath.Walk(dir, func(p string, _ os.FileInfo, err error) error {
		if err == nil && p != dir {
			t.Errorf("left behind after a refused adoption: %s", p)
		}
		return nil
	})
}

func TestJoinPendingKnownKeyRefusedLeavesNothing(t *testing.T) {
	a := newAdoptFixture(t)
	allowAdopt(t)
	// Another authenticator: the published seed cannot be unsealed here,
	// as when the touch times out.
	useAuthenticator(t, newFakeAuthenticator())
	home := emptyHome(t)
	p := pendingFor(t, a.victim.PublicKey, a.victim.Fingerprint)
	newID := p.defaultID()

	out, err := captureStdout(func() error { return initLocalModeFor(p, initOpts{}) })
	if err == nil {
		t.Fatalf("adopted although the sealed seed does not unseal:\n%s", out)
	}
	for _, want := range []string{"registered in the vault as machine " + a.victim.ID, "not adopting it (nothing changed)"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q: %v", want, err)
		}
	}
	if !strings.Contains(out, "Checking whether the vault already knows this key") {
		t.Errorf("no vault check announced:\n%s", out)
	}
	for _, bad := range []string{backedLine, newID, "Machine ID"} {
		if strings.Contains(out, bad) {
			t.Errorf("output names a new identity (%q) before/without adoption:\n%s", bad, out)
		}
	}
	assertDirEmpty(t, home)
}

func TestJoinPendingKnownKeyAdoptsOnlyThatID(t *testing.T) {
	a := newAdoptFixture(t)
	allowAdopt(t)
	emptyHome(t)
	p := pendingFor(t, a.victim.PublicKey, a.victim.Fingerprint)
	newID := p.defaultID()

	out, err := captureStdout(func() error { return initLocalModeFor(p, initOpts{}) })
	if err != nil {
		t.Fatalf("adoption: %v\n%s", err, out)
	}
	check := strings.Index(out, "Checking whether the vault already knows this key")
	known := strings.Index(out, "This key is already registered in the vault as machine")
	if check < 0 || known < check {
		t.Errorf("want the vault check before the adoption line:\n%s", out)
	}
	for _, want := range []string{"Recovered the pq seed from the vault", "Machine already registered in vault"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, backedLine) || (newID != a.victim.ID && strings.Contains(out, newID)) {
		t.Errorf("output names a new identity:\n%s", out)
	}
	if n := strings.Count(out, "Machine ID"); n != 1 {
		t.Errorf("Machine ID printed %d times, want once:\n%s", n, out)
	}
	mi, err := vault.LoadMachineInfo()
	if err != nil || mi.ID != a.victim.ID || mi.PQ == nil {
		t.Fatalf("machine-info after adoption: %+v, %v", mi, err)
	}
	if mi.KeySource == nil || mi.KeySource.Source != pkcs11Name {
		t.Errorf("key source not kept: %+v", mi.KeySource)
	}
}

func TestJoinPendingUnknownKeyCreatesIdentity(t *testing.T) {
	newLocalUpgradeFixture(t)
	emptyHome(t)
	priv, err := nvcrypto.GenerateRSAKeypair()
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := nvcrypto.EncodePublicKeyPEM(&priv.PublicKey)
	fp, _ := nvcrypto.GenerateFingerprint(&priv.PublicKey)
	p := pendingFor(t, string(pub), fp)

	out, err := captureStdout(func() error { return initLocalModeFor(p, initOpts{}) })
	if err != nil {
		t.Fatalf("join with a new key: %v\n%s", err, out)
	}
	id := p.defaultID()
	for _, want := range []string{"Checking whether the vault already knows this key", fmt.Sprintf("Machine %s %s", id, backedLine), "Machine added to vault"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	mi, err := vault.LoadMachineInfo()
	if err != nil || mi.ID != id {
		t.Fatalf("machine-info: %+v, %v", mi, err)
	}
}

// Global mode: the refused adoption also removes the clone this run made and
// the home it created, so a retry starts clean.
func TestJoinGlobalPendingKnownKeyRefusedLeavesNothing(t *testing.T) {
	a := newAdoptFixture(t)
	bare := bareVaultWithMachine(t, a.victim)
	useAuthenticator(t, newFakeAuthenticator())
	home := emptyHome(t)
	t.Chdir(t.TempDir())
	p := pendingFor(t, a.victim.PublicKey, a.victim.Fingerprint)

	out, err := captureStdout(func() error { return initGlobalMode("acme/vault", p, initOpts{}) })
	if err == nil || !strings.Contains(err.Error(), "not adopting it (nothing changed)") {
		t.Fatalf("want a refused adoption: %v\n%s", err, out)
	}
	if strings.Contains(out, backedLine) || strings.Contains(out, "Machine ID") {
		t.Errorf("output names a new identity:\n%s", out)
	}
	assertDirEmpty(t, home)

	// The retry (the right security key) starts clean and adopts.
	useAuthenticator(t, a.auth)
	p = pendingFor(t, a.victim.PublicKey, a.victim.Fingerprint)
	out, err = captureStdout(func() error { return initGlobalMode("acme/vault", p, initOpts{}) })
	if err != nil || !strings.Contains(out, "using that identity") {
		t.Fatalf("retry: %v\n%s", err, out)
	}
	if mi, _ := vault.LoadMachineInfo(); mi == nil || mi.ID != a.victim.ID {
		t.Fatalf("retry did not adopt %s: %+v", a.victim.ID, mi)
	}
	if got := gitRun(t, bare, "log", "--format=%s"); got != "seed" {
		t.Errorf("an adoption pushed something: %q", got)
	}
}

// bareVaultWithMachine is a local bare org vault (acme/vault) listing m, which
// `git@github.com:acme/vault.git` is redirected to.
func bareVaultWithMachine(t *testing.T, m *types.MachineInfo) string {
	t.Helper()
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no shell")
	}
	tmp := t.TempDir()
	bare := filepath.Join(tmp, "vault.git")
	work := filepath.Join(tmp, "work")
	gitCfg := filepath.Join(tmp, "gitconfig")
	cfg := fmt.Sprintf("[user]\n\tname = t\n\temail = t@example.invalid\n[commit]\n\tgpgsign = false\n[init]\n\tdefaultBranch = main\n[gc]\n\tauto = 0\n\tautoDetach = false\n[receive]\n\tautogc = false\n[maintenance]\n\tauto = false\n\tautoDetach = false\n"+
		"[url %q]\n\tinsteadOf = git@github.com:acme/vault.git\n", bare)
	if err := os.WriteFile(gitCfg, []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", gitCfg)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	gitRun(t, tmp, "init", "--bare", bare)
	gitRun(t, tmp, "clone", bare, work)
	// Org layout: machines/ at the repo root (work is not under orgs/, so
	// GetVaultPaths would pick the project layout).
	if err := vault.SaveMachineInfo(filepath.Join(work, vault.MachinesDir, m.ID+".json"), m); err != nil {
		t.Fatal(err)
	}
	gitRun(t, work, "add", "-A")
	gitRun(t, work, "commit", "-m", "seed")
	gitRun(t, work, "push", "origin", "HEAD")
	return bare
}
