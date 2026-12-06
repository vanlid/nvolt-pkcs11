package vault

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/testhome"
	"github.com/iluxav/nvolt/pkg/types"
)

func sshRefHome(t *testing.T) *HomePaths {
	t.Helper()
	testhome.Set(t, t.TempDir())
	t.Setenv("NVOLT_CONFIG", "")
	t.Setenv("PQVOLT_CONFIG", "")
	hp, err := GetHomePaths()
	if err != nil {
		t.Fatal(err)
	}
	return hp
}

func x25519SPKI(t *testing.T) []byte {
	t.Helper()
	k, _ := ecdh.X25519().GenerateKey(rand.Reader)
	der, err := x509.MarshalPKIXPublicKey(k.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestInitializeMachineFromKeyFile(t *testing.T) {
	hp := sshRefHome(t)
	keyPath := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(keyPath, []byte("not read here"), 0o600); err != nil {
		t.Fatal(err)
	}
	spki := x25519SPKI(t)
	mi, err := InitializeMachineFromKeyFile("box", keyPath, "x25519", spki)
	if err != nil {
		t.Fatal(err)
	}
	if mi.KeyType != "x25519" || mi.KeySource == nil || mi.KeySource.Source != "software" || mi.KeySource.Path != keyPath {
		t.Fatalf("machine info %+v / %+v", mi, mi.KeySource)
	}
	if !strings.Contains(mi.PublicKey, "BEGIN PUBLIC KEY") || !strings.HasPrefix(mi.Fingerprint, "SHA256:") || !strings.HasPrefix(mi.ID, "box-") {
		t.Fatalf("machine info %+v", mi)
	}
	ok, err := IsMachineInitialized()
	if err != nil || !ok {
		t.Fatalf("IsMachineInitialized = %v, %v", ok, err)
	}
	// The guard: private_key.pem is a directory with a README naming the key.
	st, err := os.Stat(hp.PrivateKey)
	if err != nil || !st.IsDir() {
		t.Fatalf("private_key.pem guard: %v %v", st, err)
	}
	readme, err := os.ReadFile(filepath.Join(hp.PrivateKey, KeyRefReadme))
	if err != nil || !strings.Contains(string(readme), keyPath) {
		t.Fatalf("guard README: %q %v", readme, err)
	}
	if !IsKeyRefGuard(hp.PrivateKey) {
		t.Fatal("IsKeyRefGuard false")
	}
	// Never a second identity.
	if _, err := InitializeMachineFromKeyFile("box", keyPath, "x25519", spki); err == nil {
		t.Fatal("second init succeeded")
	}
	if _, err := InitializeMachine("again"); err == nil {
		t.Fatal("InitializeMachine replaced a key-file identity")
	}
	// The old loader reads private_key.pem and fails, never a wrong key.
	if _, err := LoadPrivateKey(); err == nil {
		t.Fatal("LoadPrivateKey read the guard")
	}
}

func TestInitializeMachineFromKeyFileNeedsAbsolutePath(t *testing.T) {
	sshRefHome(t)
	if _, err := InitializeMachineFromKeyFile("", "relative/id_rsa", "x25519", x25519SPKI(t)); err == nil {
		t.Fatal("relative path accepted")
	}
}

// machines/<id>.json in a vault never carries the local key path.
func TestAddMachineToVaultDropsKeyPath(t *testing.T) {
	dir := t.TempDir()
	if err := InitializeVaultDirectory(dir); err != nil {
		t.Fatal(err)
	}
	paths := GetVaultPaths(dir, "")
	mi := &types.MachineInfo{ID: "m1", PublicKey: "x", Fingerprint: "SHA256:x", KeyType: "rsa",
		KeySource: &types.KeySource{Source: "software", Path: "/home/me/.ssh/id_rsa", PQSealer: "software"}}
	if err := AddMachineToVault(paths, mi); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(paths.GetMachineInfoPath("m1"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), ".ssh") || strings.Contains(string(data), `"path"`) {
		t.Fatalf("vault record leaks the key path:\n%s", data)
	}
	var got types.MachineInfo
	_ = json.Unmarshal(data, &got)
	if got.KeySource == nil || got.KeySource.PQSealer != "software" {
		t.Fatalf("other key_source fields lost: %+v", got.KeySource)
	}
	if mi.KeySource.Path == "" {
		t.Fatal("caller's machine info modified")
	}
}
