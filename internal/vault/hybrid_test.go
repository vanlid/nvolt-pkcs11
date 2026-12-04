package vault

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/crypto"
	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/types"
)

// tempLocalVault points NVOLT_CONFIG at a temp home and returns paths for a
// local (.nvolt) vault in another temp dir.
func tempLocalVault(t *testing.T) (*Paths, string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("NVOLT_CONFIG", home)
	vaultPath := filepath.Join(t.TempDir(), ".nvolt")
	if err := InitializeVaultDirectory(vaultPath); err != nil {
		t.Fatal(err)
	}
	return GetVaultPaths(vaultPath, ""), home
}

func setCurrentMachine(t *testing.T, home string, m *types.MachineInfo) {
	t.Helper()
	if err := SaveMachineInfo(filepath.Join(home, MachinesDir, MachineInfoFile), m); err != nil {
		t.Fatal(err)
	}
}

func spkiPEM(t *testing.T, pub any) (string, string) {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), hybrid.Fingerprint(der)
}

func withPQ(t *testing.T, m *types.MachineInfo) {
	t.Helper()
	seed, err := hybrid.GenerateMLKEMSeed()
	if err != nil {
		t.Fatal(err)
	}
	_, ek, err := hybrid.NewMLKEMKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	m.PQ = &types.PQInfo{Alg: model.AlgMLKEM, PublicKey: base64.StdEncoding.EncodeToString(ek), Fingerprint: hybrid.Fingerprint(ek), Sealer: "software"}
}

func rsaInfo(t *testing.T, id string) (*types.MachineInfo, *rsa.PrivateKey) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p, fp := spkiPEM(t, &priv.PublicKey)
	return &types.MachineInfo{ID: id, PublicKey: p, Fingerprint: fp, Hostname: "h"}, priv
}

func p256Info(t *testing.T, id string) *types.MachineInfo {
	t.Helper()
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p, fp := spkiPEM(t, priv.PublicKey())
	m := &types.MachineInfo{ID: id, PublicKey: p, Fingerprint: fp, Hostname: "h", KeyType: "p256"}
	withPQ(t, m)
	return m
}

func TestListMachinesSkipsMarkerAcceptsP256(t *testing.T) {
	paths, _ := tempLocalVault(t)
	r, _ := rsaInfo(t, "r1")
	for _, m := range []*types.MachineInfo{r, p256Info(t, "e1")} {
		if err := AddMachineToVault(paths, m); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(paths.Machines, model.MarkerFileName), []byte(model.MarkerContent), 0o644); err != nil {
		t.Fatal(err)
	}
	ms, err := ListMachines(paths)
	if err != nil {
		t.Fatalf("ListMachines: %v", err)
	}
	if len(ms) != 2 {
		t.Fatalf("want r1 and e1 only, got %d: %+v", len(ms), ms)
	}
	for _, m := range ms {
		if m.ID == "" {
			t.Fatal("marker listed as a machine")
		}
	}
}

func TestWrapMasterKeyForMachinesV1UnwrapsWithOldCrypto(t *testing.T) {
	paths, home := tempLocalVault(t)
	m, priv := rsaInfo(t, "m1")
	if err := AddMachineToVault(paths, m); err != nil {
		t.Fatal(err)
	}
	setCurrentMachine(t, home, m)
	mk := make([]byte, 32)
	rand.Read(mk)
	if err := WrapMasterKeyForMachines(paths, "default", mk, "m1", true); err != nil {
		t.Fatalf("WrapMasterKeyForMachines: %v", err)
	}
	b, err := os.ReadFile(paths.GetWrappedKeyPath("default", "m1"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte(`"version"`)) {
		t.Fatalf("v1 file must have no version: %s", b)
	}
	var w types.WrappedKey
	if err := json.Unmarshal(b, &w); err != nil {
		t.Fatal(err)
	}
	ct, _ := base64.StdEncoding.DecodeString(w.WrappedKey)
	if got, err := crypto.UnwrapKey(priv, ct); err != nil || !bytes.Equal(got, mk) {
		t.Fatalf("old crypto.UnwrapKey: %v", err)
	}
	if got, err := UnwrapMasterKey(paths, "default", priv); err != nil || !bytes.Equal(got, mk) {
		t.Fatalf("UnwrapMasterKey: %v", err)
	}
	if _, err := os.Stat(filepath.Join(paths.Machines, model.MarkerFileName)); !os.IsNotExist(err) {
		t.Fatal("v1-only vault must not get the marker")
	}
}

func TestUnwrapMasterKeyAccessDenied(t *testing.T) {
	paths, home := tempLocalVault(t)
	m, priv := rsaInfo(t, "m1")
	setCurrentMachine(t, home, m)
	_, err := UnwrapMasterKey(paths, "default", priv)
	if err == nil || !strings.Contains(err.Error(), "access denied to 'default' environment") {
		t.Fatalf("want access denied, got %v", err)
	}
}

func TestUnwrapMasterKeyV2WithoutPQKey(t *testing.T) {
	paths, home := tempLocalVault(t)
	m, priv := rsaInfo(t, "m1")
	withPQ(t, m)
	if err := AddMachineToVault(paths, m); err != nil {
		t.Fatal(err)
	}
	setCurrentMachine(t, home, m)
	mk := make([]byte, 32)
	rand.Read(mk)
	if err := WrapMasterKeyForExistingMachines(paths, "default", mk, "m1"); err != nil {
		t.Fatalf("WrapMasterKeyForExistingMachines: %v", err)
	}
	_, err := UnwrapMasterKey(paths, "default", priv)
	if err == nil || !strings.Contains(err.Error(), "this machine has no PQ key loaded") {
		t.Fatalf("want no-PQ-key error, got %v", err)
	}
}

func TestGrantMachineAccessP256(t *testing.T) {
	paths, _ := tempLocalVault(t)
	e := p256Info(t, "e1")
	if err := AddMachineToVault(paths, e); err != nil {
		t.Fatal(err)
	}
	mk := make([]byte, 32)
	rand.Read(mk)
	granted, err := GrantMachineAccess(paths, "default", "e1", mk, "admin")
	if err != nil || !granted {
		t.Fatalf("GrantMachineAccess: %v %v", granted, err)
	}
	b, err := os.ReadFile(paths.GetWrappedKeyPath("default", "e1"))
	if err != nil {
		t.Fatal(err)
	}
	if _, w2, err := model.ParseWrapped(b); err != nil || w2 == nil || w2.Classical.Alg != model.AlgP256 {
		t.Fatalf("want v2 p256 wrap, err %v", err)
	}
	if _, err := os.Stat(filepath.Join(paths.Machines, model.MarkerFileName)); err != nil {
		t.Fatalf("marker missing: %v", err)
	}
}

func TestCoreVaultProject(t *testing.T) {
	home := t.TempDir()
	t.Setenv("NVOLT_CONFIG", home)
	org := filepath.Join(home, OrgsDir, "o", "r")
	if got := coreVault(GetVaultPaths(org, "proj")).Project; got != "proj" {
		t.Fatalf("org vault project = %q, want proj", got)
	}
	local := filepath.Join(t.TempDir(), ".nvolt")
	if got := coreVault(GetVaultPaths(local, "ignored")).Project; got != "" {
		t.Fatalf("project vault project = %q, want empty", got)
	}
}
