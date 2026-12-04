package seal

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"path/filepath"
	"testing"
)

func testPEM(t *testing.T) []byte {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
}

func TestSoftwareSealerRoundTrip(t *testing.T) {
	s := NewSoftwareSealer(testPEM(t))
	seed := bytes.Repeat([]byte{7}, 64)
	blob, err := s.Seal(seed)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(blob, seed) {
		t.Fatal("blob contains plaintext seed")
	}
	got, err := s.Unseal(blob)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, seed) {
		t.Fatal("seed mismatch")
	}
}

func TestSoftwareSealerWrongKey(t *testing.T) {
	blob, err := NewSoftwareSealer(testPEM(t)).Seal([]byte("seed"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewSoftwareSealer(testPEM(t)).Unseal(blob); err == nil {
		t.Fatal("expected failure with a different key")
	}
	tampered := append([]byte(nil), blob...)
	tampered[len(tampered)-1] ^= 1
	s := NewSoftwareSealer([]byte("k"))
	if _, err := s.Unseal(tampered); err == nil {
		t.Fatal("expected failure on tampered blob")
	}
}

func TestSealedBlobHeader(t *testing.T) {
	s := NewSoftwareSealer(testPEM(t))
	blob, err := s.Seal([]byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(blob, []byte("NVPQ1")) {
		t.Fatalf("bad magic: %q", blob[:5])
	}
	name, payload, err := DecodeBlob(blob)
	if err != nil || name != "software" || len(payload) == 0 {
		t.Fatalf("DecodeBlob = %q, %d bytes, %v", name, len(payload), err)
	}
	if s.Name() != "software" {
		t.Fatal(s.Name())
	}
	// header layout: magic | uint16 BE name length | name
	if blob[5] != 0 || blob[6] != 8 || string(blob[7:15]) != "software" {
		t.Fatalf("bad name header: %v", blob[:15])
	}
	// malformed / foreign blobs are rejected
	for _, bad := range [][]byte{nil, []byte("NVPQ"), []byte("XXXXX\x00\x01a"), []byte("NVPQ1\x00\x09ab")} {
		if _, _, err := DecodeBlob(bad); err == nil {
			t.Fatalf("DecodeBlob(%q) accepted", bad)
		}
	}
	other := EncodeBlob("tpm", []byte("p"))
	if _, err := s.Unseal(other); err == nil {
		t.Fatal("software sealer opened a tpm blob")
	}
}

func TestSealedPath(t *testing.T) {
	got := SealedPath("/h", "m1")
	if want := filepath.Join("/h", ".nvolt", "pq", "m1.sealed"); got != want {
		t.Fatalf("%s != %s", got, want)
	}
}
