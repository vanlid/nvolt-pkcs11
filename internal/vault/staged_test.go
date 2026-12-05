package vault

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"os"
	"strings"
	"testing"
)

// rc2 item 25 C: WrapMasterKeyForMachines stages all wraps; an I/O error on
// one file (its temp file cannot be created) leaves every old wrap in place
// and writes no new one.
func TestWrapMasterKeyForMachinesIOErrorKeepsOldSet(t *testing.T) {
	paths, home := tempLocalVault(t)
	m1, k1 := rsaInfo(t, "m1")
	m2, k2 := rsaInfo(t, "m2")
	if err := AddMachineToVault(paths, m1); err != nil {
		t.Fatal(err)
	}
	if err := AddMachineToVault(paths, m2); err != nil {
		t.Fatal(err)
	}
	setCurrentMachine(t, home, m1)
	oldMK := make([]byte, 32)
	rand.Read(oldMK)
	if err := WrapMasterKeyForMachines(paths, "default", oldMK, "m1", true); err != nil {
		t.Fatal(err)
	}
	m3 := p256Info(t, "m3")
	if err := AddMachineToVault(paths, m3); err != nil {
		t.Fatal(err)
	}
	before := map[string][]byte{}
	for _, id := range []string{"m1", "m2"} {
		b, err := os.ReadFile(paths.GetWrappedKeyPath("default", id))
		if err != nil {
			t.Fatal(err)
		}
		before[id] = b
	}
	block := paths.GetWrappedKeyPath("default", "m3") + ".rotate.tmp"
	if err := os.MkdirAll(block, 0o755); err != nil {
		t.Fatal(err)
	}
	newMK := make([]byte, 32)
	rand.Read(newMK)
	err := WrapMasterKeyForMachines(paths, "default", newMK, "m1", true)
	if err == nil || !strings.Contains(err.Error(), "nothing changed") {
		t.Fatalf("want staging failure, got %v", err)
	}
	_ = os.Remove(block)
	for id, k := range map[string]*rsa.PrivateKey{"m1": k1, "m2": k2} {
		b, _ := os.ReadFile(paths.GetWrappedKeyPath("default", id))
		if !bytes.Equal(b, before[id]) {
			t.Fatalf("%s: wrap file changed", id)
		}
		got, err := coreVault(paths).Unwrap("default", id, ClassicalKeyFromDecrypter(k), nil)
		if err != nil || !bytes.Equal(got, oldMK) {
			t.Fatalf("%s: old wrap not intact: %v", id, err)
		}
	}
	if FileExists(paths.GetWrappedKeyPath("default", "m3")) {
		t.Fatal("m3 got a wrap")
	}
	if left, err := coreVault(paths).RotationLeftovers(); err != nil || len(left) != 0 {
		t.Fatalf("leftovers %v %v", left, err)
	}
}
