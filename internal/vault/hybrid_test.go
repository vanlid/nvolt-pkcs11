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
	"io"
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
	if err := os.WriteFile(filepath.Join(paths.Machines, model.MarkerFileName), model.MarkerContent(true), 0o644); err != nil {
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
	if got, err := UnwrapMasterKey(paths, "default", ClassicalKeyFromDecrypter(priv), nil); err != nil || !bytes.Equal(got, mk) {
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
	_, err := UnwrapMasterKey(paths, "default", ClassicalKeyFromDecrypter(priv), nil)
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
	_, err := UnwrapMasterKey(paths, "default", ClassicalKeyFromDecrypter(priv), nil)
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

// captureStdout runs f with os.Stdout redirected and returns what it printed.
func captureStdout(t *testing.T, f func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stdout
	os.Stdout = w
	done := make(chan []byte)
	go func() { b, _ := io.ReadAll(r); done <- b }()
	f()
	w.Close()
	os.Stdout = orig
	return string(<-done)
}

// Rotation (sync) re-encrypts secrets before wrapping: a refused machine that
// must be rewrapped must abort before ANY wrap or marker is written.
func TestWrapMasterKeyForMachinesRefusalWritesNothing(t *testing.T) {
	for _, refusedID := range []string{"a-old", "z-old"} {
		t.Run(refusedID, func(t *testing.T) {
			paths, _ := tempLocalVault(t)
			old, _ := rsaInfo(t, refusedID)
			self, _ := rsaInfo(t, "m-self")
			withPQ(t, self)
			for _, m := range []*types.MachineInfo{old, self} {
				if err := AddMachineToVault(paths, m); err != nil {
					t.Fatal(err)
				}
			}
			mk := make([]byte, 32)
			if err := grantForTest(paths, refusedID, mk); err != nil {
				t.Fatal(err)
			}
			before, _ := os.ReadFile(paths.GetWrappedKeyPath("default", refusedID))
			if err := model.SavePolicy(filepath.Dir(paths.Machines), model.Policy{MinScheme: "hybrid"}); err != nil {
				t.Fatal(err)
			}
			for _, auto := range []bool{true, false} {
				err := WrapMasterKeyForMachines(paths, "default", mk, "m-self", auto)
				if err == nil || !strings.Contains(err.Error(), refusedID) {
					t.Fatalf("auto=%v: want refusal naming %s, got %v", auto, refusedID, err)
				}
			}
			if after, _ := os.ReadFile(paths.GetWrappedKeyPath("default", refusedID)); !bytes.Equal(before, after) {
				t.Fatal("refused machine's wrap changed")
			}
			// (the marker already exists: AddMachineToVault wrote it for m-self)
			if FileExists(paths.GetWrappedKeyPath("default", "m-self")) {
				t.Fatal("nothing may be written when a machine to rewrap is refused")
			}
		})
	}
}

// A machine without access that would be refused is skipped without asking
// "Grant access?"; the rest proceeds.
func TestWrapMasterKeyForMachinesNoPromptForRefused(t *testing.T) {
	paths, _ := tempLocalVault(t)
	// ec-nopq held a hybrid wrap (prod) and then lost its pq block: refused as
	// a downgrade. (A pq-less EC machine that never had one is grantable under
	// policy v1 since item 20F.)
	ec := p256Info(t, "ec-nopq")
	self, _ := rsaInfo(t, "m-self")
	for _, m := range []*types.MachineInfo{ec, self} {
		if err := AddMachineToVault(paths, m); err != nil {
			t.Fatal(err)
		}
	}
	if ec.PQ == nil {
		t.Fatal("fixture: p256Info must have a pq block")
	}
	if err := CoreVault(paths).WrapFor(ec, "prod", make([]byte, 32), "m-self"); err != nil {
		t.Fatal(err)
	}
	ec.PQ = nil
	if err := SaveMachineInfo(filepath.Join(paths.Machines, ec.ID+".json"), ec); err != nil {
		t.Fatal(err)
	}
	var err error
	out := captureStdout(t, func() {
		err = WrapMasterKeyForMachines(paths, "default", make([]byte, 32), "m-self", false)
	})
	if err != nil {
		t.Fatalf("WrapMasterKeyForMachines: %v", err)
	}
	if strings.Contains(out, "Grant access?") {
		t.Fatalf("must not prompt for a machine that would be refused:\n%s", out)
	}
	if !strings.Contains(out, "ec-nopq") || !strings.Contains(out, "pqvolt machine upgrade") {
		t.Fatalf("want a skip notice naming the machine and the fix:\n%s", out)
	}
	if !FileExists(paths.GetWrappedKeyPath("default", "m-self")) || FileExists(paths.GetWrappedKeyPath("default", "ec-nopq")) {
		t.Fatal("want m-self wrapped and ec-nopq skipped")
	}
}

// grantForTest grants id access to "default" (test helper).
func grantForTest(paths *Paths, id string, mk []byte) error {
	_, err := GrantMachineAccess(paths, "default", id, mk, "test")
	return err
}

func TestAddMachineToVaultWritesMarkerForV2Machines(t *testing.T) {
	paths, _ := tempLocalVault(t)
	marker := filepath.Join(paths.Machines, model.MarkerFileName)
	r, _ := rsaInfo(t, "r1")
	if err := AddMachineToVault(paths, r); err != nil {
		t.Fatal(err)
	}
	if FileExists(marker) {
		t.Fatal("plain RSA machine must not create the marker")
	}
	if err := AddMachineToVault(paths, r); err == nil {
		t.Fatal("existing machine must be refused")
	}
	if err := AddMachineToVault(paths, p256Info(t, "e1")); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(marker)
	if err != nil || !bytes.Equal(b, model.MarkerContent(true)) {
		t.Fatalf("project-vault marker not written: %v", err)
	}
	if m, err := LoadMachineInfoFromFile(filepath.Join(paths.Machines, "e1.json")); err != nil || m.KeyType != "p256" {
		t.Fatalf("machine file: %v %v", m, err)
	}
}

func TestUnwrapMasterKeyV2WithPQKey(t *testing.T) {
	paths, home := tempLocalVault(t)
	m, priv := rsaInfo(t, "m1")
	seed, err := hybrid.GenerateMLKEMSeed()
	if err != nil {
		t.Fatal(err)
	}
	pq, ek, err := hybrid.NewMLKEMKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	m.PQ = &types.PQInfo{Alg: model.AlgMLKEM, PublicKey: base64.StdEncoding.EncodeToString(ek), Fingerprint: hybrid.Fingerprint(ek), Sealer: "software"}
	if err := AddMachineToVault(paths, m); err != nil {
		t.Fatal(err)
	}
	setCurrentMachine(t, home, m)
	mk := make([]byte, 32)
	rand.Read(mk)
	if err := WrapMasterKeyForExistingMachines(paths, "default", mk, "m1"); err != nil {
		t.Fatal(err)
	}
	got, err := UnwrapMasterKey(paths, "default", ClassicalKeyFromDecrypter(priv), pq)
	if err != nil || !bytes.Equal(got, mk) {
		t.Fatalf("UnwrapMasterKey v2: %v", err)
	}
}

func TestPublishMachinePQ(t *testing.T) {
	paths, _ := tempLocalVault(t)
	m, _ := rsaInfo(t, "m1")
	if err := AddMachineToVault(paths, m); err != nil {
		t.Fatal(err)
	}
	pqm, _ := rsaInfo(t, "unused")
	withPQ(t, pqm)
	if err := PublishMachinePQ(paths, "m1", pqm.PQ); err != nil {
		t.Fatalf("PublishMachinePQ: %v", err)
	}
	if _, err := os.Stat(filepath.Join(paths.Machines, model.MarkerFileName)); err != nil {
		t.Fatalf("marker must be written before a pq machine: %v", err)
	}
	ms, err := ListMachines(paths)
	if err != nil || len(ms) != 1 {
		t.Fatalf("ListMachines: %v %d", err, len(ms))
	}
	if ms[0].PQ == nil || ms[0].PQ.PublicKey != pqm.PQ.PublicKey || ms[0].PublicKey != m.PublicKey {
		t.Fatalf("pq not published / classical key changed: %+v", ms[0])
	}
	if err := PublishMachinePQ(paths, "nobody", pqm.PQ); err == nil {
		t.Fatal("want an error for a machine not in the vault")
	}
}
