package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/keyprovider"
	"github.com/iluxav/nvolt/internal/testhome"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/types"
)

// rc2 item 26: `pqvolt machine forget`, end to end on files (token and
// keychain calls through seams; the real token deletion is tested on SoftHSM
// and swtpm in internal/keyprovider).

// tokenCalls records forgetTokenObjects calls.
func tokenCalls(t *testing.T) *[]keyprovider.TokenForget {
	t.Helper()
	var calls []keyprovider.TokenForget
	orig := forgetTokenObjects
	forgetTokenObjects = func(tf keyprovider.TokenForget) (keyprovider.TokenForgetResult, error) {
		calls = append(calls, tf)
		return keyprovider.TokenForgetResult{KeyObjects: 2, SealKeys: tf.SealLabels}, nil
	}
	t.Cleanup(func() { forgetTokenObjects = orig })
	return &calls
}

func noKeychain(t *testing.T) {
	t.Helper()
	orig := keychainSeedExists
	keychainSeedExists = func(string) (bool, error) { return false, nil }
	t.Cleanup(func() { keychainSeedExists = orig })
}

func terminal(t *testing.T, on bool) {
	t.Helper()
	orig := stdinIsTerminal
	stdinIsTerminal = func() bool { return on }
	t.Cleanup(func() { stdinIsTerminal = orig })
}

func writeSealed(t *testing.T, id, suffix string) string {
	t.Helper()
	p, err := keyprovider.SealedPath(id)
	if err != nil {
		t.Fatal(err)
	}
	p += suffix
	if err := seal.WriteSealed(p, []byte("NVPQ1\x00\x08software-payload")); err != nil {
		t.Fatal(err)
	}
	return p
}

func forget(t *testing.T, id string, retired, force, yes bool) (string, error) {
	t.Helper()
	return captureStdout(func() error { return runMachineForget(id, retired, force, yes) })
}

// Active in the vault of the current directory: refused without --force,
// nothing deleted; --force deletes with a warning.
func TestForgetRefusesActiveMachine(t *testing.T) {
	noKeychain(t)
	f := newLocalUpgradeFixture(t)
	hp, _ := vault.GetHomePaths()
	sealed := writeSealed(t, f.self.ID, "")
	_, err := forget(t, f.self.ID, false, false, true)
	if err == nil || !strings.Contains(err.Error(), "still in") || !strings.Contains(err.Error(), "--force") || !strings.Contains(err.Error(), "stale") {
		t.Fatalf("want active refusal, got %v", err)
	}
	for _, p := range []string{hp.MachineInfo, hp.PrivateKey, sealed} {
		if !vault.FileExists(p) {
			t.Fatalf("refusal deleted %s", p)
		}
	}
	out, err := forget(t, f.self.ID, false, true, true)
	if err != nil {
		t.Fatalf("--force: %v\n%s", err, out)
	}
	if !strings.Contains(out, "--force: machine "+f.self.ID+" is still in") {
		t.Fatalf("no --force warning:\n%s", out)
	}
	for _, p := range []string{hp.MachineInfo, hp.PrivateKey, sealed} {
		if vault.FileExists(p) {
			t.Fatalf("%s not deleted", p)
		}
	}
	// The vault is not changed.
	if !vault.FileExists(vault.GetVaultPaths(f.vaultPath, "").GetMachineInfoPath(f.self.ID)) {
		t.Fatal("forget changed the vault")
	}
}

// The same machine in an org vault under ~/.nvolt/orgs/ is also active.
func TestForgetRefusesMachineInOrgVault(t *testing.T) {
	noKeychain(t)
	self := newMachineInFixture(t)
	t.Chdir(t.TempDir())
	hp, _ := vault.GetHomePaths()
	repo := filepath.Join(hp.Orgs, "acme", "secrets")
	if err := vault.AddMachineToVault(vault.GetVaultPaths(repo, ""), self); err != nil {
		t.Fatal(err)
	}
	_, err := forget(t, self.ID, false, false, true)
	if err == nil || !strings.Contains(err.Error(), repo) || !strings.Contains(err.Error(), "git -C "+repo+" pull") {
		t.Fatalf("want refusal naming the org vault and git pull, got %v", err)
	}
}

// Not a terminal and no --yes: refused, nothing deleted. A terminal answer
// other than "yes" aborts.
func TestForgetConfirmation(t *testing.T) {
	noKeychain(t)
	self := newMachineInFixture(t)
	t.Chdir(t.TempDir())
	hp, _ := vault.GetHomePaths()
	terminal(t, false)
	if _, err := forget(t, self.ID, false, false, false); err == nil || !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("want --yes refusal, got %v", err)
	}
	terminal(t, true)
	if _, err := withStdin(t, "y\n", func() error { return runMachineForget(self.ID, false, false, false) }); !errors.Is(err, ErrAborted) {
		t.Fatalf("want ErrAborted for 'y', got %v", err)
	}
	if !vault.FileExists(hp.MachineInfo) || !vault.FileExists(hp.PrivateKey) {
		t.Fatal("deleted without confirmation")
	}
	out, err := withStdin(t, "yes\n", func() error { return runMachineForget(self.ID, false, false, false) })
	if err != nil || vault.FileExists(hp.MachineInfo) || vault.FileExists(hp.PrivateKey) {
		t.Fatalf("yes: %v\n%s", err, out)
	}
	if !strings.Contains(out, "Will delete:") || !strings.Contains(out, "no pqvolt identity any more") {
		t.Fatalf("output:\n%s", out)
	}
}

// A machine whose key is an SSH key file referenced in place: the file is
// never touched, only the guard folder (pqvolt's reference) goes.
func TestForgetKeyFileUntouched(t *testing.T) {
	noKeychain(t)
	home := t.TempDir()
	testhome.Set(t, home)
	t.Setenv("NVOLT_CONFIG", "")
	t.Chdir(t.TempDir())
	hp, _ := vault.GetHomePaths()
	if err := vault.InitializeHomeDirectory(); err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(home, ".ssh", "id_ed25519")
	content := []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nnot-a-real-key\n-----END OPENSSH PRIVATE KEY-----\n")
	if err := os.MkdirAll(filepath.Dir(keyFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, content, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := vault.WriteKeyRefGuard(hp.PrivateKey, keyFile); err != nil {
		t.Fatal(err)
	}
	mi := &types.MachineInfo{ID: "kf-machine", PublicKey: otherMachine(t).PublicKey, KeyType: "ed25519",
		KeySource: &types.KeySource{Source: "software", Path: keyFile, PQSealer: "software"}}
	if err := vault.SaveMachineInfo(hp.MachineInfo, mi); err != nil {
		t.Fatal(err)
	}
	sealed := writeSealed(t, mi.ID, "")
	out, err := forget(t, mi.ID, false, false, true)
	if err != nil {
		t.Fatalf("forget: %v\n%s", err, out)
	}
	got, err := os.ReadFile(keyFile)
	if err != nil || !bytes.Equal(got, content) {
		t.Fatalf("the key file was touched: %v", err)
	}
	if vault.FileExists(hp.PrivateKey) || vault.FileExists(sealed) || vault.FileExists(hp.MachineInfo) {
		t.Fatalf("guard/sealed/machine-info left:\n%s", out)
	}
	if !strings.Contains(out, keyFile) || !strings.Contains(out, "never touched") {
		t.Fatalf("output does not say the key file is untouched:\n%s", out)
	}
}

// A YubiKey/PIV machine: no token call at all; the message says the slot
// is untouched.
func TestForgetPIVMachineNoTokenCall(t *testing.T) {
	noKeychain(t)
	calls := tokenCalls(t)
	home := t.TempDir()
	testhome.Set(t, home)
	t.Setenv("NVOLT_CONFIG", "")
	t.Chdir(t.TempDir())
	hp, _ := vault.GetHomePaths()
	if err := vault.InitializeHomeDirectory(); err != nil {
		t.Fatal(err)
	}
	mi := &types.MachineInfo{ID: "yk-machine", PublicKey: otherMachine(t).PublicKey,
		KeySource: &types.KeySource{Source: "pkcs11", Module: "/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so", URI: "pkcs11:token=PIV_II;id=%03", PinMode: "prompt", PQSealer: "fido2"}}
	if err := vault.SaveMachineInfo(hp.MachineInfo, mi); err != nil {
		t.Fatal(err)
	}
	writeSealed(t, mi.ID, "")
	out, err := forget(t, mi.ID, false, false, true)
	if err != nil {
		t.Fatalf("forget: %v\n%s", err, out)
	}
	if len(*calls) != 0 {
		t.Fatalf("token touched on a PIV machine: %+v", *calls)
	}
	if !strings.Contains(out, "slot is untouched") || !strings.Contains(out, "untouched (PIV/YubiKey)") {
		t.Fatalf("output:\n%s", out)
	}
}

// A TPM machine: one call for the key pair (machine's public key), one for
// the seal keys.
func TestForgetTPMMachineTokenCalls(t *testing.T) {
	noKeychain(t)
	calls := tokenCalls(t)
	home := t.TempDir()
	testhome.Set(t, home)
	t.Setenv("NVOLT_CONFIG", "")
	t.Chdir(t.TempDir())
	hp, _ := vault.GetHomePaths()
	if err := vault.InitializeHomeDirectory(); err != nil {
		t.Fatal(err)
	}
	mi := &types.MachineInfo{ID: "tpm-machine", PublicKey: otherMachine(t).PublicKey,
		KeySource: &types.KeySource{Source: "pkcs11", Module: "embedded", URI: "pkcs11:token=wolfPKCS11;id=%01;type=private", PinMode: "env", PQSealer: "tpm"}}
	if err := vault.SaveMachineInfo(hp.MachineInfo, mi); err != nil {
		t.Fatal(err)
	}
	out, err := forget(t, mi.ID, false, false, true)
	if err != nil {
		t.Fatalf("forget: %v\n%s", err, out)
	}
	if len(*calls) != 2 || !bytes.Equal((*calls)[0].KeySPKI, spkiOf(mi.PublicKey)) || len((*calls)[1].SealLabels) != 2 {
		t.Fatalf("calls %+v", *calls)
	}
	if vault.FileExists(hp.MachineInfo) {
		t.Fatal("machine-info kept")
	}
}

// A failed token deletion keeps machine-info.json (it records where the key is).
func TestForgetFailureKeepsMachineInfo(t *testing.T) {
	noKeychain(t)
	orig := forgetTokenObjects
	forgetTokenObjects = func(keyprovider.TokenForget) (keyprovider.TokenForgetResult, error) {
		return keyprovider.TokenForgetResult{}, errors.New("CKR_PIN_INCORRECT")
	}
	t.Cleanup(func() { forgetTokenObjects = orig })
	testhome.Set(t, t.TempDir())
	t.Setenv("NVOLT_CONFIG", "")
	t.Chdir(t.TempDir())
	hp, _ := vault.GetHomePaths()
	_ = vault.InitializeHomeDirectory()
	mi := &types.MachineInfo{ID: "tpm-fail", PublicKey: otherMachine(t).PublicKey,
		KeySource: &types.KeySource{Source: "pkcs11", Module: "embedded", URI: "pkcs11:token=wolfPKCS11;id=%01", PinMode: "env"}}
	if err := vault.SaveMachineInfo(hp.MachineInfo, mi); err != nil {
		t.Fatal(err)
	}
	if _, err := forget(t, mi.ID, false, false, true); err == nil || !strings.Contains(err.Error(), "could not be deleted") {
		t.Fatalf("want failure, got %v", err)
	}
	if !vault.FileExists(hp.MachineInfo) {
		t.Fatal("machine-info deleted although the token key is still there")
	}
}

// Another (removed) machine's leftovers: its sealed files go; this
// computer's identity is untouched.
func TestForgetOtherMachineLeftovers(t *testing.T) {
	noKeychain(t)
	self := newMachineInFixture(t)
	t.Chdir(t.TempDir())
	hp, _ := vault.GetHomePaths()
	s1 := writeSealed(t, "old-id", "")
	s2 := writeSealed(t, "old-id", ".prev")
	out, err := forget(t, "old-id", false, false, true)
	if err != nil {
		t.Fatalf("forget: %v\n%s", err, out)
	}
	if vault.FileExists(s1) || vault.FileExists(s2) {
		t.Fatal("sealed files left")
	}
	if mi, err := vault.LoadMachineInfo(); err != nil || mi.ID != self.ID || !vault.FileExists(hp.PrivateKey) {
		t.Fatalf("this computer's identity was touched: %v", err)
	}
	out, err = forget(t, "nothing-here", false, false, true)
	if err != nil || !strings.Contains(out, "Nothing to forget") {
		t.Fatalf("empty: %v\n%s", err, out)
	}
}

// The keychain item is deleted through the keychain seam (macOS).
func TestForgetKeychainItem(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("login keychain: macOS only")
	}
	newMachineInFixture(t)
	t.Chdir(t.TempDir())
	origE, origD := keychainSeedExists, deleteKeychainSeed
	t.Cleanup(func() { keychainSeedExists, deleteKeychainSeed = origE, origD })
	var deleted []string
	keychainSeedExists = func(id string) (bool, error) { return id == "se-old", nil }
	deleteKeychainSeed = func(id string) error { deleted = append(deleted, id); return nil }
	out, err := forget(t, "se-old", false, false, true)
	if err != nil || strings.Join(deleted, ",") != "se-old" || !strings.Contains(out, "keychain item") {
		t.Fatalf("keychain: %v %v\n%s", deleted, err, out)
	}
}

// --retired after rebind --software: the recorded token key is destroyed,
// the record goes, the identity stays.
func TestForgetRetiredAfterRebind(t *testing.T) {
	noKeychain(t)
	calls := tokenCalls(t)
	self := newMachineInFixture(t)
	t.Chdir(t.TempDir())
	hp, _ := vault.GetHomePaths()
	old := &types.KeySource{Source: "pkcs11", Module: "embedded", URI: "pkcs11:token=wolfPKCS11;id=%02", PinMode: "env", PQSealer: "software"}
	if err := recordRetiredSource(self, old, &types.KeySource{Source: "software"}, "rebind"); err != nil {
		t.Fatal(err)
	}
	// Same token object again, and a rebind that keeps the token: no new entry.
	_ = recordRetiredSource(self, old, &types.KeySource{Source: "software"}, "rebind")
	_ = recordRetiredSource(self, old, old, "rebind")
	rec, err := loadRetiredRecord(retiredRecordPath(hp.Root, self.ID))
	if err != nil || rec == nil || len(rec.Sources) != 1 || rec.Sources[0].KeySource.PQSealer != "" {
		t.Fatalf("record %+v %v", rec, err)
	}
	out, err := forget(t, "", true, false, true)
	if err != nil {
		t.Fatalf("forget --retired: %v\n%s", err, out)
	}
	if len(*calls) != 1 || !bytes.Equal((*calls)[0].KeyID, []byte{2}) {
		t.Fatalf("calls %+v", *calls)
	}
	if vault.FileExists(retiredRecordPath(hp.Root, self.ID)) {
		t.Fatal("record kept")
	}
	if !vault.FileExists(hp.MachineInfo) || !vault.FileExists(hp.PrivateKey) {
		t.Fatal("--retired deleted the current identity")
	}
	if _, err := forget(t, "other-id", true, false, true); err == nil || !strings.Contains(err.Error(), "this computer's identity only") {
		t.Fatalf("--retired for another id: %v", err)
	}
}

// --retired with a replaced pq seed while a vault still lists another pq key
// for the machine: refused without --force.
func TestForgetRetiredPQOldRefusedWhileVaultListsOldKey(t *testing.T) {
	noKeychain(t)
	f := newLocalUpgradeFixture(t)
	hp, _ := vault.GetHomePaths()
	mi, _ := vault.LoadMachineInfo()
	mi.PQ = &types.PQInfo{Fingerprint: "SHA256:new"}
	mi.KeySource = &types.KeySource{Source: "software", PQSealer: "software"}
	if err := vault.SaveMachineInfo(hp.MachineInfo, mi); err != nil {
		t.Fatal(err)
	}
	if err := vault.PublishMachinePQ(vault.GetVaultPaths(f.vaultPath, ""), mi.ID, &types.PQInfo{Alg: "ML-KEM-768", PublicKey: "b2xk", Fingerprint: "SHA256:old"}); err != nil {
		t.Fatal(err)
	}
	prev := writeSealed(t, mi.ID, ".prev")
	_, err := forget(t, "", true, false, true)
	if err == nil || !strings.Contains(err.Error(), "older post-quantum key") || !vault.FileExists(prev) {
		t.Fatalf("want refusal, got %v", err)
	}
	if out, err := forget(t, "", true, true, true); err != nil || vault.FileExists(prev) {
		t.Fatalf("--force: %v\n%s", err, out)
	}
}

// offerForget without a terminal prints the command; with nothing left it
// prints nothing.
func TestOfferForgetPrintsCommand(t *testing.T) {
	noKeychain(t)
	newMachineInFixture(t)
	t.Chdir(t.TempDir())
	terminal(t, false)
	writeSealed(t, "gone-id", "")
	out, _ := captureStdout(func() error { offerForget("gone-id", false, "prompt"); return nil })
	if !strings.Contains(out, "pqvolt machine forget gone-id") {
		t.Fatalf("output:\n%s", out)
	}
	out, _ = captureStdout(func() error { offerForget("other-id", false, "prompt"); return nil })
	if strings.TrimSpace(out) != "" {
		t.Fatalf("nothing to offer, but printed:\n%s", out)
	}
	// pin_mode env never asks, even on a terminal.
	terminal(t, true)
	out, _ = captureStdout(func() error { offerForget("gone-id", false, "env"); return nil })
	if !strings.Contains(out, "pqvolt machine forget gone-id") || strings.Contains(out, "[y/N]") {
		t.Fatalf("env output:\n%s", out)
	}
	// prompt on a terminal: asks; "n" keeps everything.
	out, _ = withStdin(t, "n\n", func() error { offerForget("gone-id", false, "prompt"); return nil })
	if !strings.Contains(out, "Forget it now? [y/N]") || !strings.Contains(out, "Kept.") {
		t.Fatalf("prompt output:\n%s", out)
	}
	p, _ := keyprovider.SealedPath("gone-id")
	if !vault.FileExists(p) {
		t.Fatal("declined offer deleted")
	}
	out, _ = withStdin(t, "y\n", func() error { offerForget("gone-id", false, "prompt"); return nil })
	if vault.FileExists(p) {
		t.Fatalf("accepted offer kept the file:\n%s", out)
	}
}
