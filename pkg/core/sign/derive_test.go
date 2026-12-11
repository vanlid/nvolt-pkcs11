package sign

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
)

func fill(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func TestEnvSeedDiffersFromMasterAndMachineSeed(t *testing.T) {
	mk := fill(0x01)
	seed, err := EnvSeedFromMaster(mk)
	if err != nil {
		t.Fatal(err)
	}
	if len(seed) != SeedSize || bytes.Equal(seed, mk) {
		t.Fatal("env seed equals the master key")
	}
	ek, err := EnvKeyFromMaster(mk)
	if err != nil {
		t.Fatal(err)
	}
	if ek.Public().Equal(mustKey(t, mk).Public()) {
		t.Fatal("env key equals the machine key of the same bytes")
	}
	if !ek.Public().Equal(mustKey(t, seed).Public()) {
		t.Fatal("EnvKeyFromMaster != NewKeyFromSeed(EnvSeedFromMaster)")
	}
	if !bytes.Equal(mk, fill(0x01)) {
		t.Fatal("master key was modified")
	}
}

func TestEnvKeyDeterministic(t *testing.T) {
	a, err := EnvKeyFromMaster(fill(0x02))
	if err != nil {
		t.Fatal(err)
	}
	b, err := EnvKeyFromMaster(fill(0x02))
	if err != nil {
		t.Fatal(err)
	}
	c, err := EnvKeyFromMaster(fill(0x03))
	if err != nil {
		t.Fatal(err)
	}
	if !a.Public().Equal(b.Public()) || a.Public().Equal(c.Public()) {
		t.Fatal("env key not deterministic per master key")
	}
}

// MasterKeyID of 32 x 0x01 (pinned; also in testdata/vectors/signed/env-key.json).
const masterKeyID01 = "fb5ec9c31f6999a2a01064e25a28dd33"

func TestMasterKeyIDStable(t *testing.T) {
	id, err := MasterKeyID(fill(0x01))
	if err != nil {
		t.Fatal(err)
	}
	if len(id) != 32 || !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(id) {
		t.Fatalf("id %q", id)
	}
	if id != masterKeyID01 {
		t.Fatalf("id %s", id)
	}
}

func TestMasterKeyIDDiffers(t *testing.T) {
	a, _ := MasterKeyID(fill(0x01))
	b, _ := MasterKeyID(fill(0x02))
	if a == b {
		t.Fatal("equal IDs for different keys")
	}
}

func TestMasterKeyIDRejectsLength(t *testing.T) {
	for _, n := range []int{0, 16, 31, 33} {
		if _, err := MasterKeyID(make([]byte, n)); err == nil || err.Error() != "sign: master key must be 32 bytes" {
			t.Fatalf("len %d: %v", n, err)
		}
		if _, err := EnvSeedFromMaster(make([]byte, n)); err == nil || err.Error() != "sign: master key must be 32 bytes" {
			t.Fatalf("env seed len %d: %v", n, err)
		}
		if _, err := EnvKeyFromMaster(make([]byte, n)); err == nil {
			t.Fatalf("env key len %d accepted", n)
		}
	}
}

func TestVaultIDFormat(t *testing.T) {
	id := VaultID(mustKey(t, seedN(0)).Public())
	if !regexp.MustCompile(`^pqv1-[a-z2-7]{52}$`).MatchString(id) {
		t.Fatalf("vault ID %q", id)
	}
	if err := CheckVaultID(id); err != nil {
		t.Fatal(err)
	}
	if VaultID(mustKey(t, seedN(1)).Public()) == id {
		t.Fatal("equal vault IDs for different roots")
	}
	body := id[len(VaultIDPrefix):]
	for _, bad := range []string{
		strings.ToUpper(id),
		VaultIDPrefix + strings.ToUpper(body),
		"pqv2-" + body,
		"pqv1" + body,
		body,
		VaultIDPrefix + body[:51],
		VaultIDPrefix + body + "a",
		VaultIDPrefix + body[:51] + "1",
		"",
	} {
		if err := CheckVaultID(bad); err == nil || err.Error() != "sign: invalid vault ID" {
			t.Fatalf("%q: %v", bad, err)
		}
	}
	if VaultID(PublicKey{}) != "" {
		t.Fatal("vault ID of a malformed key")
	}
}

func TestShortVaultID(t *testing.T) {
	if got := ShortVaultID("pqv1-abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnop"); got != "ABCD-EFGH-IJKL-MNOP-QRST" {
		t.Fatalf("short %q", got)
	}
}

// A7 (review 25.4): signed-vault secrets are encrypted with a key derived
// from the master key, never with the master key itself.
func TestSecretKeyFromMasterSeparate(t *testing.T) {
	mk := fill(0x01)
	sk, err := SecretKeyFromMaster(mk)
	if err != nil {
		t.Fatal(err)
	}
	seed, _ := EnvSeedFromMaster(mk)
	if len(sk) != 32 || bytes.Equal(sk, mk) || bytes.Equal(sk, seed) {
		t.Fatal("secret key not separate from the master key and the env seed")
	}
	again, _ := SecretKeyFromMaster(mk)
	if !bytes.Equal(sk, again) {
		t.Fatal("not deterministic")
	}
	if !bytes.Equal(mk, fill(0x01)) {
		t.Fatal("master key was modified")
	}
	if _, err := SecretKeyFromMaster(fill(0x01)[:31]); err == nil {
		t.Fatal("short master key accepted")
	}
}
