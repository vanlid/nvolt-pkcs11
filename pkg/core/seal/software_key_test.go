package seal

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"testing"
)

func TestSoftwareKeySealerRoundTrip(t *testing.T) {
	mat := []byte("pkcs8 der of some key")
	seed := bytes.Repeat([]byte{7}, 64)
	blob, err := SealSeed(NewSoftwareKeySealer(mat), seed)
	if err != nil {
		t.Fatal(err)
	}
	name, _, err := DecodeBlob(blob)
	if err != nil || name != "software" {
		t.Fatalf("blob name %q %v (want software: same pq_sealer, same header)", name, err)
	}
	// A fresh sealer from the same material (another process) opens it.
	got, err := UnsealSeed(NewSoftwareKeySealer(append([]byte(nil), mat...)), blob)
	if err != nil || !bytes.Equal(got, seed) {
		t.Fatalf("round trip: %v", err)
	}
	if _, err := UnsealSeed(NewSoftwareKeySealer([]byte("other key")), blob); err == nil {
		t.Fatal("other key material opened the blob")
	}
}

// The key-material sealer and the PEM-text sealer never derive the same key,
// even from identical input bytes (distinct HKDF info).
func TestSoftwareKeySealerDomainSeparated(t *testing.T) {
	mat := []byte("same bytes")
	seed := bytes.Repeat([]byte{9}, 64)
	blob, err := SealSeed(NewSoftwareKeySealer(mat), seed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := UnsealSeed(NewSoftwareSealer(mat), blob); err == nil {
		t.Fatal("PEM sealer opened a key-material blob")
	}
	blob2, _ := SealSeed(NewSoftwareSealer(mat), seed)
	if _, err := UnsealSeed(NewSoftwareKeySealer(mat), blob2); err == nil {
		t.Fatal("key-material sealer opened a PEM blob")
	}
	// Pin the derivation: HKDF-SHA256(ikm=material, salt=none, info, 32).
	want, _ := hkdf.Key(sha256.New, mat, nil, "nvolt/seal/software-ssh", 32)
	if s := NewSoftwareKeySealer(mat).(softwareSealer); !bytes.Equal(s.key, want) {
		t.Fatal("derivation changed")
	}
}
