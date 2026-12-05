package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	nvcrypto "github.com/iluxav/nvolt/internal/crypto"
	"github.com/iluxav/nvolt/internal/keyprovider"
	"github.com/iluxav/nvolt/internal/sshtest"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/types"
)

func rebindSoftwareTo(path string) (string, error) {
	rebindPKCS11, rebindSoftware = false, true
	rebindModule, rebindURI, rebindPinMode = "", "", "prompt"
	rebindPrivkey = path
	defer func() { rebindPrivkey = "" }()
	return captureStdout(runRebind)
}

// sealSoftwareSeed seals a seed with the machine's current software sealer
// and records pq_sealer software (what `machine upgrade --sealer software`
// leaves on disk; no vault needed here).
func sealSoftwareSeed(t *testing.T) []byte {
	t.Helper()
	mi, err := vault.LoadMachineInfo()
	if err != nil {
		t.Fatal(err)
	}
	src := types.KeySource{Source: "software"}
	if mi.KeySource != nil {
		src = *mi.KeySource
	}
	src.PQSealer = keyprovider.SealerSoftware
	s, err := keyprovider.SealerFor(mi.ID, &src)
	if err != nil {
		t.Fatal(err)
	}
	seed := bytes.Repeat([]byte{0x42}, 64)
	blob, err := seal.SealSeed(s, seed)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := keyprovider.SealedPath(mi.ID)
	if err := seal.WriteSealed(p, blob); err != nil {
		t.Fatal(err)
	}
	mi.KeySource = &src
	hp, _ := vault.GetHomePaths()
	if err := vault.SaveMachineInfo(hp.MachineInfo, mi); err != nil {
		t.Fatal(err)
	}
	return seed
}

func currentSeed(t *testing.T) []byte {
	t.Helper()
	mi, _ := vault.LoadMachineInfo()
	seed, err := keyprovider.UnsealSeed(mi.ID, mi.KeySource)
	if err != nil {
		t.Fatalf("unseal: %v", err)
	}
	return seed
}

// An RSA machine created the nvolt way (private_key.pem) whose key is also
// the user's SSH key: rebind --software --privkey <OpenSSH file> references
// the file, re-seals a software-sealed seed under the key material, and then
// works without private_key.pem.
func TestRebindSoftwareToSSHKeyFile(t *testing.T) {
	hp := freshHome(t)
	if _, err := vault.InitializeMachine("rb"); err != nil {
		t.Fatal(err)
	}
	priv, err := vault.LoadPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	seed := sealSoftwareSeed(t)
	sshPath := filepath.Join(t.TempDir(), "id_rsa")
	os.WriteFile(sshPath, sshtest.Marshal(t, priv, "pw"), 0o600)
	before := sshtest.Snapshot(t, sshPath)
	answerPassphrase(t, "pw")

	out, err := rebindSoftwareTo(sshPath)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "same key is now used for SSH and the vault") || !strings.Contains(out, "still holds a copy") {
		t.Fatalf("output:\n%s", out)
	}
	mi, _ := vault.LoadMachineInfo()
	if mi.KeySource.Path != sshPath || mi.KeySource.PQSealer != keyprovider.SealerSoftware {
		t.Fatalf("key source %+v", mi.KeySource)
	}
	// The seed now opens without private_key.pem (sealed under the SSH key).
	if err := os.Remove(hp.PrivateKey); err != nil {
		t.Fatal(err)
	}
	if got := currentSeed(t); !bytes.Equal(got, seed) {
		t.Fatal("seed changed")
	}
	if _, _, err := keyprovider.LoadClassicalKey(); err != nil {
		t.Fatalf("classical key after rebind: %v", err)
	}
	sshtest.AssertUntouched(t, sshPath, before)

	// The file moves: re-point it (no re-seal needed: same key material).
	moved := filepath.Join(t.TempDir(), "id_rsa_moved")
	data, _ := os.ReadFile(sshPath)
	os.WriteFile(moved, data, 0o600)
	os.Remove(sshPath)
	keyprovider.ResetKeyFileCache()
	if _, _, err := keyprovider.LoadClassicalKey(); err == nil || !strings.Contains(err.Error(), sshPath) {
		t.Fatalf("moved file: %v", err)
	}
	answerPassphrase(t, "pw", "pw")
	if out, err := rebindSoftwareTo(moved); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !vault.IsKeyRefGuard(hp.PrivateKey) {
		t.Fatal("no guard after private_key.pem was removed")
	}
	if got := currentSeed(t); !bytes.Equal(got, seed) {
		t.Fatal("seed changed after re-point")
	}

	// Back to a PEM file of the same key: guard replaced, seed re-sealed
	// under the PEM text again, path dropped.
	pemBytes, _ := nvcrypto.EncodePrivateKeyPEM(priv)
	pemPath := filepath.Join(t.TempDir(), "k.pem")
	os.WriteFile(pemPath, pemBytes, 0o600)
	if out, err := rebindSoftwareTo(pemPath); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	mi, _ = vault.LoadMachineInfo()
	if mi.KeySource.Path != "" || vault.IsKeyRefGuard(hp.PrivateKey) {
		t.Fatalf("still a key-file machine: %+v", mi.KeySource)
	}
	if got := currentSeed(t); !bytes.Equal(got, seed) {
		t.Fatal("seed changed after going back to PEM")
	}
	s, _ := keyprovider.SealerFor(mi.ID, mi.KeySource)
	blob, _ := os.ReadFile(func() string { p, _ := keyprovider.SealedPath(mi.ID); return p }())
	if _, err := seal.UnsealSeed(s, blob); err != nil {
		t.Fatal(err)
	}
	pemNow, _ := os.ReadFile(hp.PrivateKey)
	if _, err := seal.UnsealSeed(seal.NewSoftwareSealer(pemNow), blob); err != nil {
		t.Fatalf("not sealed under the PEM text: %v", err)
	}
}

func TestRebindKeyFileRefusals(t *testing.T) {
	freshHome(t)
	dir := t.TempDir()
	p, _ := sshtest.Write(t, dir, "id_ed25519", sshtest.Ed25519, "")
	answerPassphrase(t)
	if _, err := captureStdout(func() error { return runMachineInitWith(machineInitOpts{privkey: p}) }); err != nil {
		t.Fatal(err)
	}
	miBefore, _ := os.ReadFile(func() string { hp, _ := vault.GetHomePaths(); return hp.MachineInfo }())
	other, _ := sshtest.Write(t, dir, "other", sshtest.Ed25519, "")
	before := sshtest.Snapshot(t, other)
	if _, err := rebindSoftwareTo(other); err == nil || !strings.Contains(err.Error(), "doesn't match this machine's identity") {
		t.Fatalf("other key: %v", err)
	}
	sshtest.AssertUntouched(t, other, before)
	if _, err := rebindSoftwareTo(""); err == nil || !strings.Contains(err.Error(), "--privkey <new path>") {
		t.Fatalf("no --privkey on a key-file machine: %v", err)
	}
	miAfter, _ := os.ReadFile(func() string { hp, _ := vault.GetHomePaths(); return hp.MachineInfo }())
	if !bytes.Equal(miBefore, miAfter) {
		t.Fatal("refused rebind changed machine-info.json")
	}
	// rebind --pkcs11 on an x25519 identity: refused with the reason.
	rebindPKCS11, rebindSoftware = true, false
	defer func() { rebindPKCS11 = false }()
	if err := runRebind(); err == nil || !strings.Contains(err.Error(), "RSA identity") {
		t.Fatalf("rebind --pkcs11 on x25519: %v", err)
	}
}
