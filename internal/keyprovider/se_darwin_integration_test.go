//go:build darwin && integration

package keyprovider

// Live tests on the Mac: real Secure Enclave (via bin/pqvolt-se, built with
// `make pqvolt-se`) and the real login keychain (service nvolt-pq-test, every
// item deleted afterwards). Run:
//
//	make pqvolt-se && go test -tags integration ./internal/keyprovider/

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/iluxav/nvolt/internal/testhome"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
)

const testKeychainService = "nvolt-pq-test"

// useBuiltHelper points NVOLT_SE_HELPER at <repo>/bin/pqvolt-se.
func useBuiltHelper(t *testing.T) {
	t.Helper()
	p, err := filepath.Abs(filepath.Join("..", "..", "bin", "pqvolt-se"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("%s missing: run `make pqvolt-se` first (%v)", p, err)
	}
	t.Setenv("NVOLT_SE_HELPER", p)
}

// useTestService makes keychain sealers use service nvolt-pq-test.
func useTestService(t *testing.T) {
	t.Helper()
	old := keychainService
	keychainService = testKeychainService
	t.Cleanup(func() { keychainService = old })
}

func deleteTestItem(t *testing.T, account string) {
	t.Helper()
	k, err := newKeychainSealerFor(testKeychainService, account)
	if err != nil {
		t.Errorf("cleanup: %v", err)
		return
	}
	if err := k.Delete(); err != nil {
		t.Errorf("cleanup keychain item %s/%s: %v", testKeychainService, account, err)
	}
}

func TestSecureEnclaveECDHMatchesSoftware(t *testing.T) {
	useBuiltHelper(t)
	blob := filepath.Join(t.TempDir(), "se", "k.key")
	if err := os.MkdirAll(filepath.Dir(blob), 0o700); err != nil {
		t.Fatal(err)
	}
	ck, der, err := NewSecureEnclaveKey(blob)
	if err != nil {
		t.Fatalf("NewSecureEnclaveKey: %v", err)
	}
	st, err := os.Stat(blob)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("blob: %v mode %v", err, st.Mode().Perm())
	}
	t.Logf("SE blob %d bytes, public key DER %d bytes", st.Size(), len(der))
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		t.Fatal(err)
	}
	sePub, err := pub.(*ecdsa.PublicKey).ECDH()
	if err != nil {
		t.Fatal(err)
	}
	eph, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	want, err := eph.ECDH(sePub)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ck.Recover(eph.PublicKey().Bytes())
	if err != nil {
		t.Fatalf("SE ECDH: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("Secure Enclave ECDH differs from software ECDH")
	}
	// Reopening the blob gives the same key.
	k2, err := OpenSecureEnclaveKey(blob)
	if err != nil {
		t.Fatal(err)
	}
	got2, err := k2.Recover(eph.PublicKey().Bytes())
	if err != nil || !bytes.Equal(got2, want) {
		t.Fatalf("reopened SE key ECDH: %v", err)
	}
}

func TestKeychainSealerRoundTrip(t *testing.T) {
	useTestService(t)
	const account = "nvolt-integration-roundtrip"
	deleteTestItem(t, account) // leftovers of an aborted run
	t.Cleanup(func() { deleteTestItem(t, account) })

	k, err := newKeychainSealerFor(testKeychainService, account)
	if err != nil {
		t.Fatal(err)
	}
	seed := make([]byte, 64)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	blob, err := seal.SealSeed(k, seed)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	got, err := seal.UnsealSeed(k, blob)
	if err != nil || !bytes.Equal(got, seed) {
		t.Fatalf("unseal: %v", err)
	}
	// The item is readable by the security tool under the documented
	// service/account (value = hex seed).
	kc, _ := loginKeychainPath()
	out, err := exec.Command("/usr/bin/security", "find-generic-password", "-s", testKeychainService, "-a", account, kc).CombinedOutput()
	if err != nil {
		t.Fatalf("item not found by security: %v\n%s", err, out)
	}
	// A different seed is refused, the stored one kept.
	other := bytes.Repeat([]byte{1}, 64)
	if _, err := seal.SealSeed(k, other); err == nil {
		t.Fatal("overwrite with a different seed accepted")
	}
	if got, err := seal.UnsealSeed(k, blob); err != nil || !bytes.Equal(got, seed) {
		t.Fatalf("stored seed changed: %v", err)
	}
}

// Full `machine init --key-type p256 --secure-enclave` path in a temp HOME:
// real SE key + real keychain item (test service), then a v2 wrap round trip
// through LoadClassicalKey + LazyPQKey.
func TestInitSecureEnclaveMachineLive(t *testing.T) {
	useBuiltHelper(t)
	useTestService(t)
	home := t.TempDir()
	testhome.Set(t, home)
	t.Setenv("NVOLT_CONFIG", "")

	mi, err := InitSecureEnclaveMachine("se-itest")
	if err != nil {
		t.Fatalf("InitSecureEnclaveMachine: %v", err)
	}
	t.Cleanup(func() { deleteTestItem(t, mi.ID) })
	t.Logf("machine %s key_type %s key_source %+v", mi.ID, mi.KeyType, *mi.KeySource)

	ck, closeFn, err := LoadClassicalKey()
	if err != nil {
		t.Fatal(err)
	}
	defer closeFn()
	pq, err := LazyPQKey(mi.ID)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	v := vaultops.Vault{MachinesDir: filepath.Join(dir, "machines"), WrappedKeysDir: filepath.Join(dir, "wrapped_keys"), SecretsDir: filepath.Join(dir, "secrets")}
	if err := vault.AddMachineToVault(&vault.Paths{Machines: v.MachinesDir}, mi); err != nil {
		t.Fatal(err)
	}
	mk := bytes.Repeat([]byte{9}, 32)
	if err := v.WrapFor(mi, "default", mk, mi.ID); err != nil {
		t.Fatal(err)
	}
	got, err := v.Unwrap("default", mi.ID, ck, pq)
	if err != nil || !bytes.Equal(got, mk) {
		t.Fatalf("v2 unwrap with SE + keychain: %v", err)
	}
}
