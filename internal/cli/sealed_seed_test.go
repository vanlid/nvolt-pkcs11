package cli

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	nvcrypto "github.com/iluxav/nvolt/internal/crypto"
	"github.com/iluxav/nvolt/internal/keyprovider"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/types"
)

// fakeAuthenticator is a deterministic stand-in for a FIDO2 security key:
// the same secret (the same "YubiKey") derives the same sealing key on any
// computer. It seals like the real fido2 sealer (AES-GCM, AAD bound).
type fakeAuthenticator struct{ secret []byte }

func newFakeAuthenticator() *fakeAuthenticator {
	s := make([]byte, 32)
	rand.Read(s)
	return &fakeAuthenticator{secret: s}
}

type fakeFIDO2Sealer struct {
	a         *fakeAuthenticator
	machineID string
}

func (fakeFIDO2Sealer) Name() string { return keyprovider.SealerFIDO2 }

func (s fakeFIDO2Sealer) gcm() cipher.AEAD {
	k, _ := hkdf.Key(sha256.New, s.a.secret, nil, "fake-fido2|"+s.machineID, 32)
	b, _ := aes.NewCipher(k)
	g, _ := cipher.NewGCM(b)
	return g
}

func (s fakeFIDO2Sealer) SealBound(seed, aad []byte) ([]byte, error) {
	g := s.gcm()
	n := make([]byte, g.NonceSize())
	rand.Read(n)
	return g.Seal(n, n, seed, aad), nil
}

func (s fakeFIDO2Sealer) UnsealBound(p, aad []byte) ([]byte, error) {
	g := s.gcm()
	if len(p) < g.NonceSize() {
		return nil, errors.New("fake fido2: truncated")
	}
	out, err := g.Open(nil, p[:g.NonceSize()], p[g.NonceSize():], aad)
	if err != nil {
		return nil, errors.New("fake fido2: unseal failed (another security key?)")
	}
	return out, nil
}

func (s fakeFIDO2Sealer) Seal(seed []byte) ([]byte, error) {
	return s.SealBound(seed, []byte("unbound"))
}
func (s fakeFIDO2Sealer) Unseal(p []byte) ([]byte, error) { return s.UnsealBound(p, []byte("unbound")) }

func useAuthenticator(t *testing.T, a *fakeAuthenticator) {
	t.Helper()
	restore := keyprovider.SetFIDO2SealerForTest(func(id string) (seal.Sealer, error) {
		return fakeFIDO2Sealer{a: a, machineID: id}, nil
	})
	t.Cleanup(restore)
}

func setPublish(t *testing.T, v string) {
	t.Helper()
	old := machineUpgradePublish
	machineUpgradePublish = v
	t.Cleanup(func() { machineUpgradePublish = old })
}

// vaultFiles returns every file under dir.
func vaultFiles(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
		if err == nil && !fi.IsDir() {
			b, _ := os.ReadFile(p)
			out[p] = b
		}
		return nil
	})
	return out
}

func publishedTestSeed(t *testing.T, id string) []byte {
	t.Helper()
	mi, err := vault.LoadMachineInfo()
	if err != nil {
		t.Fatal(err)
	}
	seed, err := keyprovider.UnsealSeed(id, mi.KeySource)
	if err != nil {
		t.Fatal(err)
	}
	return seed
}

func assertNoSeed(t *testing.T, dir string, seed []byte) {
	t.Helper()
	b64 := []byte(base64.StdEncoding.EncodeToString(seed))
	for p, b := range vaultFiles(t, dir) {
		if bytes.Contains(b, seed) || bytes.Contains(b, b64) {
			t.Fatalf("%s contains the seed", p)
		}
	}
}

func pullProd(t *testing.T) error {
	t.Helper()
	out, err := captureStdout(func() error { return runPull("prod", nil, false) })
	if err == nil && !strings.Contains(out, "FOO=bar-prod") {
		t.Fatalf("pull output lacks the secret:\n%s", out)
	}
	return err
}

func TestUpgradePublishSoftwareOptIn(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	if out, err := upgrade(t, "software", false); err != nil {
		t.Fatalf("upgrade: %v\n%s", err, out)
	}
	if m := vaultMachine(t, f, f.self.ID); m.PQ.SealedSeed != nil {
		t.Fatal("software sealer published by default")
	}
	sp, _ := keyprovider.SealedPath(f.self.ID)
	if b, _ := os.ReadFile(sp); seal.IsBound(b) {
		t.Fatal("unpublished machine got a bound local blob")
	}

	setPublish(t, "true")
	if out, err := upgrade(t, "auto", false); err != nil {
		t.Fatalf("upgrade --publish-sealed: %v\n%s", err, out)
	}
	m := vaultMachine(t, f, f.self.ID)
	if m.PQ.SealedSeed == nil || m.PQ.SealedSeed.V != 1 || m.PQ.SealedSeed.Sealer != "software" {
		t.Fatalf("published: %+v", m.PQ.SealedSeed)
	}
	local, _ := os.ReadFile(sp)
	if !seal.IsBound(local) || base64.StdEncoding.EncodeToString(local) != m.PQ.SealedSeed.Blob {
		t.Fatal("local cache and vault copy differ")
	}
	home, _ := vault.LoadMachineInfo()
	if home.PQ.SealedSeed == nil || *home.PQ.SealedSeed != *m.PQ.SealedSeed {
		t.Fatal("machine-info.json lacks the published copy")
	}
	seed := publishedTestSeed(t, f.self.ID)
	assertNoSeed(t, f.vaultPath, seed)
	if err := pullProd(t); err != nil {
		t.Fatal(err)
	}
	// idempotent
	before := vaultFiles(t, f.vaultPath)
	if out, err := upgrade(t, "auto", false); err != nil || !strings.Contains(out, "nothing to do") {
		t.Fatalf("re-run: %v\n%s", err, out)
	}
	if after := vaultFiles(t, f.vaultPath); len(after) != len(before) {
		t.Fatal("re-run changed the vault")
	}

	// local cache gone: machine-info copy
	os.Remove(sp)
	if err := pullProd(t); err != nil {
		t.Fatalf("pull from the machine-info copy: %v", err)
	}
	// local cache and machine-info copy gone: vault copy
	os.Remove(sp)
	home.PQ.SealedSeed = nil
	hp, _ := vault.GetHomePaths()
	vault.SaveMachineInfo(hp.MachineInfo, home)
	if err := pullProd(t); err != nil {
		t.Fatalf("pull from the vault copy: %v", err)
	}
	if b, err := os.ReadFile(sp); err != nil || !bytes.Equal(b, local) {
		t.Fatal("local cache not rewritten from the vault copy")
	}
	// corrupt cache: vault copy
	os.WriteFile(sp, []byte("NVPQ1junk"), 0o600)
	if err := pullProd(t); err != nil {
		t.Fatalf("pull with a corrupt cache: %v", err)
	}

	// --publish-sealed=false removes the vault copy
	setPublish(t, "false")
	if out, err := upgrade(t, "auto", false); err != nil {
		t.Fatalf("unpublish: %v\n%s", err, out)
	}
	if m := vaultMachine(t, f, f.self.ID); m.PQ.SealedSeed != nil {
		t.Fatal("sealed seed still published")
	}
}

func TestUpgradeKeychainCannotPublish(t *testing.T) {
	newLocalUpgradeFixture(t)
	old := sealerFor
	sealerFor = func(id string, src *types.KeySource) (seal.Sealer, error) {
		if src.PQSealer == keyprovider.SealerKeychain {
			return plainKeychain{}, nil
		}
		return old(id, src)
	}
	t.Cleanup(func() { sealerFor = old })
	setPublish(t, "true")
	if _, err := upgrade(t, "keychain", false); err == nil || !strings.Contains(err.Error(), "not exportable") {
		t.Fatalf("keychain publish: %v", err)
	}
}

type plainKeychain struct{}

func (plainKeychain) Name() string                    { return keyprovider.SealerKeychain }
func (plainKeychain) Seal(s []byte) ([]byte, error)   { return append([]byte{}, s...), nil }
func (plainKeychain) Unseal(p []byte) ([]byte, error) { return append([]byte{}, p...), nil }

// TestFreshHomeSameAuthenticator: a fido2 machine publishes its sealed seed
// by default; on a fresh home with the same key (here the same software key
// file stands in for the same hardware key) and the same authenticator,
// join finds the machine by its public key, adopts its identity, unseals the
// vault copy and pulls. Another authenticator cannot.
func TestFreshHomeSameAuthenticator(t *testing.T) {
	auth := newFakeAuthenticator()
	useAuthenticator(t, auth)
	f := newLocalUpgradeFixture(t)
	if out, err := upgrade(t, "fido2", false); err != nil {
		t.Fatalf("upgrade fido2: %v\n%s", err, out)
	}
	m := vaultMachine(t, f, f.self.ID)
	if m.PQ.SealedSeed == nil || m.PQ.SealedSeed.Sealer != "fido2" {
		t.Fatalf("fido2 not published by default: %+v", m.PQ)
	}
	seed := publishedTestSeed(t, f.self.ID)
	assertNoSeed(t, f.vaultPath, seed)
	oldHP, _ := vault.GetHomePaths()
	keyPEM, err := os.ReadFile(oldHP.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}

	freshHome := func(t *testing.T) {
		t.Helper()
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("NVOLT_CONFIG", "")
		priv, err := decodeTestKey(keyPEM)
		if err != nil {
			t.Fatal(err)
		}
		mi, err := vault.InitializeMachineWithRSAKey("newpc", priv)
		if err != nil {
			t.Fatal(err)
		}
		if mi.ID == f.self.ID {
			t.Fatal("fixture: fresh home must start with another machine id")
		}
	}

	t.Run("same authenticator", func(t *testing.T) {
		freshHome(t)
		out, err := captureStdout(initLocalMode)
		if err != nil {
			t.Fatalf("join: %v\n%s", err, out)
		}
		if !strings.Contains(out, "Recovered the pq seed from the vault") {
			t.Fatalf("no recovery:\n%s", out)
		}
		mi, _ := vault.LoadMachineInfo()
		if mi.ID != f.self.ID || mi.KeySource == nil || mi.KeySource.PQSealer != "fido2" {
			t.Fatalf("not adopted: %+v", mi)
		}
		if vault.FileExists(vault.GetVaultPaths(f.vaultPath, "").GetMachineInfoPath("newpc")) {
			t.Fatal("registered a second machine")
		}
		sp, _ := keyprovider.SealedPath(mi.ID)
		if _, err := os.Stat(sp); err != nil {
			t.Fatalf("local cache not written: %v", err)
		}
		if err := pullProd(t); err != nil {
			t.Fatalf("pull on the fresh home: %v", err)
		}
	})

	// Lost ~/.nvolt on the same computer: the fresh home derives the SAME
	// machine ID (same name + key), so the vault already lists it; the pq
	// block and sealer must still be taken from the vault.
	t.Run("same machine id", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("NVOLT_CONFIG", "")
		priv, err := decodeTestKey(keyPEM)
		if err != nil {
			t.Fatal(err)
		}
		mi, err := vault.InitializeMachineWithRSAKey(f.self.ID[:len(f.self.ID)-8], priv)
		if err != nil {
			t.Fatal(err)
		}
		if mi.ID != f.self.ID || mi.PQ != nil {
			t.Fatalf("fixture: fresh home id %q (want %q), pq %v", mi.ID, f.self.ID, mi.PQ)
		}
		out, err := captureStdout(initLocalMode)
		if err != nil {
			t.Fatalf("join: %v\n%s", err, out)
		}
		if !strings.Contains(out, "Recovered the pq seed from the vault") {
			t.Fatalf("no recovery:\n%s", out)
		}
		mi, _ = vault.LoadMachineInfo()
		if mi.ID != f.self.ID || mi.PQ == nil || mi.KeySource == nil || mi.KeySource.PQSealer != "fido2" {
			t.Fatalf("pq identity not taken from the vault: %+v", mi)
		}
		if err := pullProd(t); err != nil {
			t.Fatalf("pull on the fresh home: %v", err)
		}
	})

	t.Run("other authenticator", func(t *testing.T) {
		useAuthenticator(t, newFakeAuthenticator())
		freshHome(t)
		out, err := captureStdout(initLocalMode)
		if err != nil {
			t.Fatalf("join: %v\n%s", err, out)
		}
		if !strings.Contains(out, "Could not unseal") {
			t.Fatalf("want an unseal warning:\n%s", out)
		}
		if err := pullProd(t); err == nil {
			t.Fatal("pull with another authenticator succeeded")
		}
	})
}

// A tampered vault copy (no local cache, no machine-info copy) never
// unseals.
func TestTamperedVaultCopyRefused(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	setPublish(t, "true")
	if out, err := upgrade(t, "software", false); err != nil {
		t.Fatalf("upgrade: %v\n%s", err, out)
	}
	sp, _ := keyprovider.SealedPath(f.self.ID)
	os.Remove(sp)
	home, _ := vault.LoadMachineInfo()
	home.PQ.SealedSeed = nil
	hp, _ := vault.GetHomePaths()
	vault.SaveMachineInfo(hp.MachineInfo, home)
	// tamper with the vault copy: nothing unseals
	p := vault.GetVaultPaths(f.vaultPath, "").GetMachineInfoPath(f.self.ID)
	m := vaultMachine(t, f, f.self.ID)
	blob, _ := base64.StdEncoding.DecodeString(m.PQ.SealedSeed.Blob)
	blob[len(blob)-1] ^= 1
	tampered := *m.PQ.SealedSeed
	tampered.Blob = base64.StdEncoding.EncodeToString(blob)
	m.PQ.SealedSeed = &tampered
	if err := vault.PublishMachinePQ(vault.GetVaultPaths(f.vaultPath, ""), f.self.ID, m.PQ); err != nil {
		t.Fatal(err)
	}
	if err := pullProd(t); err == nil {
		t.Fatal("pull with a tampered vault copy succeeded")
	}
	_ = p
}

var decodeTestKey = nvcrypto.DecodePrivateKeyPEM

// `vault verify` does not flag a published sealed seed.
func TestVaultVerifyAcceptsSealedSeed(t *testing.T) {
	newLocalUpgradeFixture(t)
	setPublish(t, "true")
	if out, err := upgrade(t, "software", false); err != nil {
		t.Fatalf("upgrade: %v\n%s", err, out)
	}
	out, err := captureStdout(runVaultVerify)
	if err != nil {
		t.Fatalf("verify: %v\n%s", err, out)
	}
	for _, line := range strings.Split(out, "\n") {
		if (strings.Contains(line, "⚠") || strings.Contains(line, "✗")) && strings.Contains(strings.ToLower(line), "sealed") &&
			!strings.Contains(line, ".gitignore not found") {
			t.Fatalf("verify flags the sealed seed: %s", line)
		}
	}
}
