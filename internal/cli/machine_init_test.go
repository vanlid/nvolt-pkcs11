package cli

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iluxav/nvolt/internal/keyprovider"
	"github.com/iluxav/nvolt/internal/testhome"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/types"
)

func TestMachineInitFlagValidation(t *testing.T) {
	testhome.Set(t, t.TempDir())
	t.Setenv("NVOLT_CONFIG", "")
	for _, c := range []struct {
		keyType string
		se      bool
		want    string
	}{
		{"p256", false, "--secure-enclave"},
		{"rsa", true, "--key-type p256"},
		{"ed25519", false, "unknown --key-type"},
	} {
		_, err := captureStdout(func() error { return runMachineInit(c.keyType, c.se, "x") })
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("init %s se=%v: %v (want %q)", c.keyType, c.se, err, c.want)
		}
	}
	hp, _ := vault.GetHomePaths()
	if _, err := os.Stat(hp.MachineInfo); !os.IsNotExist(err) {
		t.Fatal("rejected flags must not create an identity")
	}
}

func TestMachineInitRSA(t *testing.T) {
	testhome.Set(t, t.TempDir())
	t.Setenv("NVOLT_CONFIG", "")
	if out, err := captureStdout(func() error { return runMachineInit("rsa", false, "box") }); err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}
	mi, err := vault.LoadMachineInfo()
	if err != nil || !strings.HasPrefix(mi.ID, "box-") {
		t.Fatalf("machine info: %+v %v", mi, err)
	}
	if _, err := captureStdout(func() error { return runMachineInit("rsa", false, "box") }); err == nil || !strings.Contains(err.Error(), "already initialized") {
		t.Fatalf("second init: %v", err)
	}
}

// p256Self installs, in a fresh temp HOME, the identity `machine init
// --key-type p256 --secure-enclave` writes, with a software P-256 key in
// place of the Secure Enclave (cli hook loadClassicalKey) and the software
// sealer in place of the keychain.
func p256Self(t *testing.T) (*types.MachineInfo, *ecdh.PrivateKey) {
	t.Helper()
	testhome.Set(t, t.TempDir())
	t.Setenv("NVOLT_CONFIG", "")
	if err := vault.InitializeHomeDirectory(); err != nil {
		t.Fatal(err)
	}
	hp, _ := vault.GetHomePaths()
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(priv.PublicKey())
	fp := hybrid.Fingerprint(der)
	mi := p256Machine(t, vault.GenerateMachineID("mac", "mac", fp), der, keyprovider.SealerSoftware)
	mi.KeySource = &types.KeySource{Source: types.KeySourceSecureEnclave, PQSealer: keyprovider.SealerSoftware}

	// Software sealer input (stands in for the keychain here).
	pemKey := make([]byte, 64)
	_, _ = rand.Read(pemKey)
	if err := os.WriteFile(hp.PrivateKey, pemKey, 0o600); err != nil {
		t.Fatal(err)
	}
	seed, _ := hybrid.GenerateMLKEMSeed()
	_, ek, _ := hybrid.NewMLKEMKeyFromSeed(seed)
	mi.PQ.PublicKey = base64.StdEncoding.EncodeToString(ek)
	mi.PQ.Fingerprint = hybrid.Fingerprint(ek)
	blob, err := seal.SealSeed(seal.NewSoftwareSealer(pemKey), seed)
	if err != nil {
		t.Fatal(err)
	}
	sp, _ := keyprovider.SealedPath(mi.ID)
	if err := seal.WriteSealed(sp, blob); err != nil {
		t.Fatal(err)
	}
	if err := vault.SaveMachineInfo(hp.MachineInfo, mi); err != nil {
		t.Fatal(err)
	}

	old := loadClassicalKey
	loadClassicalKey = func() (hybrid.ClassicalKey, func() error, error) {
		return hybrid.NewSoftwareP256Key(priv), func() error { return nil }, nil
	}
	t.Cleanup(func() { loadClassicalKey = old })
	return mi, priv
}

// p256Machine builds a p256 machine record with a pq block (the pq key in
// it is replaced by callers that need the private half).
func p256Machine(t *testing.T, id string, der []byte, sealer string) *types.MachineInfo {
	t.Helper()
	seed, _ := hybrid.GenerateMLKEMSeed()
	_, ek, _ := hybrid.NewMLKEMKeyFromSeed(seed)
	return &types.MachineInfo{
		ID:          id,
		PublicKey:   string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
		Fingerprint: hybrid.Fingerprint(der),
		Hostname:    id,
		CreatedAt:   time.Now(),
		KeyType:     "p256",
		PQ:          &types.PQInfo{Alg: model.AlgMLKEM, PublicKey: base64.StdEncoding.EncodeToString(ek), Fingerprint: hybrid.Fingerprint(ek), Sealer: sealer},
	}
}

// R4 + spec §7.4: a P-256 (Secure Enclave) machine can init a vault, push,
// pull, grant, rotate and sync through the CLI's unwrap path.
func TestP256MachineCLIFlow(t *testing.T) {
	mi, _ := p256Self(t)
	dir := t.TempDir()
	t.Chdir(dir)

	if out, err := captureStdout(func() error { return runInit("", nil, initOpts{unsigned: true}) }); err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}
	vaultPath := filepath.Join(dir, ".nvolt")
	mp := vault.GetVaultPaths(vaultPath, "")
	if _, err := os.Stat(filepath.Join(mp.Machines, model.MarkerFileName)); err != nil {
		t.Fatalf("adding a p256 machine must write the hybrid marker: %v", err)
	}
	f := &upgradeFixture{self: mi, vaultPath: vaultPath, paths: mp}
	if m := vaultMachine(t, f, mi.ID); m.KeyType != "p256" || m.PQ == nil {
		t.Fatalf("vault machine: key_type %q pq %+v", m.KeyType, m.PQ)
	}

	if out, err := captureStdout(func() error { return runPush("", "default", "", []string{"A=1"}, false) }); err != nil {
		t.Fatalf("push: %v\n%s", err, out)
	}
	if v := wrapVersionOf(t, mp.GetWrappedKeyPath("default", mi.ID)); v != 2 {
		t.Fatalf("own wrap version %d, want 2", v)
	}
	out, err := captureStdout(func() error { return runPull("default", nil, false) })
	if err != nil || !strings.Contains(out, "A='1'") {
		t.Fatalf("pull: %v\n%s", err, out)
	}
	mk := selfKey(t, f, "default")

	// Grant an RSA machine (v1, policy v1) and a pq machine (v2).
	rsaM := addTestMachine(t, f, "rsa-1")
	pqM := addTestMachine(t, f, "pqm-1")
	givePQ(t, f, pqM)
	for _, id := range []string{rsaM.info.ID, pqM.info.ID} {
		if out, err := withStdin(t, "y\n", func() error { return runMachineGrant(id, "default", "") }); err != nil {
			t.Fatalf("grant %s: %v\n%s", id, err, out)
		}
	}
	if !bytes.Equal(unwrapAs(t, f, "default", rsaM), mk) || !bytes.Equal(unwrapAs(t, f, "default", pqM), mk) {
		t.Fatal("granted wraps do not hold the master key")
	}

	// sync re-wraps; rotate replaces the key and everyone keeps access.
	if out, err := captureStdout(func() error { return runSync(false, "default", false) }); err != nil {
		t.Fatalf("sync: %v\n%s", err, out)
	}
	if out, err := rotate(t, "", "default", false); err != nil {
		t.Fatalf("rotate: %v\n%s", err, out)
	}
	newMK := selfKey(t, f, "default")
	if bytes.Equal(newMK, mk) {
		t.Fatal("rotate kept the master key")
	}
	if !bytes.Equal(unwrapAs(t, f, "default", pqM), newMK) || !bytes.Equal(unwrapAs(t, f, "default", rsaM), newMK) {
		t.Fatal("rotated key not wrapped for the other machines")
	}
	out, err = captureStdout(func() error { return runPull("default", nil, false) })
	if err != nil || !strings.Contains(out, "A='1'") {
		t.Fatalf("pull after rotate: %v\n%s", err, out)
	}
}

// An RSA machine grants and pushes to a P-256 machine: v2 wraps the P-256
// machine opens with its ECDH key.
func TestRSAMachineGrantsP256Machine(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(priv.PublicKey())
	seed, _ := hybrid.GenerateMLKEMSeed()
	pqKey, ek, _ := hybrid.NewMLKEMKeyFromSeed(seed)
	m := p256Machine(t, "mac-1", der, keyprovider.SealerKeychain)
	m.PQ.PublicKey = base64.StdEncoding.EncodeToString(ek)
	m.PQ.Fingerprint = hybrid.Fingerprint(ek)
	if err := vault.AddMachineToVault(vault.GetVaultPaths(f.vaultPath, ""), m); err != nil {
		t.Fatal(err)
	}
	if out, err := withStdin(t, "y\n", func() error { return runMachineGrant(m.ID, "prod", "") }); err != nil {
		t.Fatalf("grant: %v\n%s", err, out)
	}
	if v := wrapVersionOf(t, f.paths.GetWrappedKeyPath("prod", m.ID)); v != 2 {
		t.Fatalf("p256 wrap version %d, want 2", v)
	}
	open := func() []byte {
		mk, err := vault.CoreVault(f.paths).Unwrap("prod", m.ID, hybrid.NewSoftwareP256Key(priv), pqKey)
		if err != nil {
			t.Fatalf("p256 unwrap: %v", err)
		}
		return mk
	}
	if !bytes.Equal(open(), f.mk["prod"]) {
		t.Fatal("p256 wrap does not hold the master key")
	}
	if out, err := captureStdout(func() error { return runPush("", "prod", "", []string{"NEW=1"}, false) }); err != nil {
		t.Fatalf("push: %v\n%s", err, out)
	}
	if !bytes.Equal(open(), f.mk["prod"]) {
		t.Fatal("push changed the master key")
	}
}

// Carried from Task 1: v1-only work never unseals the PQ key, so a sealer
// that is unavailable (locked keychain over ssh) does not break it.
func TestPullV1DoesNotUnsealPQKey(t *testing.T) {
	newLocalUpgradeFixture(t)
	hp, _ := vault.GetHomePaths()
	mi, err := vault.LoadMachineInfo()
	if err != nil {
		t.Fatal(err)
	}
	mi.KeySource = &types.KeySource{Source: "software", PQSealer: keyprovider.SealerSoftware} // sealed file absent
	if err := vault.SaveMachineInfo(hp.MachineInfo, mi); err != nil {
		t.Fatal(err)
	}
	out, err := captureStdout(func() error { return runPull("prod", nil, false) })
	if err != nil || !strings.Contains(out, "FOO='bar-prod'") {
		t.Fatalf("v1 pull with an unavailable pq sealer: %v\n%s", err, out)
	}
}

// Review focus 5: a locked keychain anywhere in the chain is printed with
// exactly the message from the global constraints.
func TestUserErrorKeychainLocked(t *testing.T) {
	wrapped := fmt.Errorf("failed to unwrap master key: failed to unwrap key: hybrid: pq decapsulate: pq key: unseal x: %w", keyprovider.ErrKeychainLocked)
	got := userError(wrapped)
	const want = "login keychain is locked (ssh session?) — run: security unlock-keychain ~/Library/Keychains/login.keychain-db"
	if got == nil || got.Error() != want {
		t.Fatalf("userError = %v", got)
	}
	other := errors.New("boom")
	if userError(other) != other || userError(nil) != nil {
		t.Fatal("other errors must pass through unchanged")
	}
}
