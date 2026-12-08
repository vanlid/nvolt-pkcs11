package seal

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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
	blob, err := SealSeed(s, seed)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(blob, seed) {
		t.Fatal("blob contains plaintext seed")
	}
	got, err := UnsealSeed(s, blob)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, seed) {
		t.Fatal("seed mismatch")
	}
}

// Sealers see only their payload: no header in Seal's output, and Unseal
// accepts exactly what Seal returned.
func TestSealerPayloadOnly(t *testing.T) {
	s := NewSoftwareSealer(testPEM(t))
	payload, err := s.Seal([]byte("seed"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.HasPrefix(payload, []byte(Magic)) {
		t.Fatal("sealer payload must not carry the blob header")
	}
	if got, err := s.Unseal(payload); err != nil || string(got) != "seed" {
		t.Fatalf("Unseal(payload) = %q, %v", got, err)
	}
	blob, err := SealSeed(s, []byte("seed"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Unseal(blob); err == nil {
		t.Fatal("sealer accepted a framed blob as payload")
	}
}

func TestSoftwareSealerWrongKey(t *testing.T) {
	blob, err := SealSeed(NewSoftwareSealer(testPEM(t)), []byte("seed"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := UnsealSeed(NewSoftwareSealer(testPEM(t)), blob); err == nil {
		t.Fatal("expected failure with a different key")
	}
	tampered := append([]byte(nil), blob...)
	tampered[len(tampered)-1] ^= 1
	s := NewSoftwareSealer([]byte("k"))
	if _, err := UnsealSeed(s, tampered); err == nil {
		t.Fatal("expected failure on tampered blob")
	}
	if _, err := s.Unseal([]byte("short")); err == nil {
		t.Fatal("expected failure on truncated payload")
	}
}

// Blobs keep the earlier layout: header | nonce | GCM(seed, aad = header).
func TestSoftwareBlobLayoutCompatible(t *testing.T) {
	pemKey := testPEM(t)
	k, err := hkdf.Key(sha256.New, pemKey, nil, softwareInfo, 32)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := aes.NewCipher(k)
	g, _ := cipher.NewGCM(blk)
	hdr := append([]byte("NVPQ1\x00\x08"), "software"...)
	nonce := make([]byte, 12)
	legacy := append(append([]byte{}, hdr...), g.Seal(nonce, nonce, []byte("seed"), hdr)...)
	got, err := UnsealSeed(NewSoftwareSealer(pemKey), legacy)
	if err != nil || string(got) != "seed" {
		t.Fatalf("legacy blob: %q %v", got, err)
	}
	// and a payload is not accepted under a header-less AAD
	if _, err := g.Open(nil, nonce, legacy[len(hdr)+12:], nil); err == nil {
		t.Fatal("header must be authenticated")
	}
}

func TestSealedBlobHeader(t *testing.T) {
	s := NewSoftwareSealer(testPEM(t))
	blob, err := SealSeed(s, []byte("x"))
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
	other, err := EncodeBlob("tpm", []byte("p"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := UnsealSeed(s, other); err == nil || !strings.Contains(err.Error(), `"tpm"`) {
		t.Fatalf("software sealer opened a tpm blob: %v", err)
	}
}

func TestEncodeBlobNameLength(t *testing.T) {
	if _, err := EncodeBlob(strings.Repeat("n", 0xffff), nil); err != nil {
		t.Fatalf("max name length refused: %v", err)
	}
	for _, n := range []int{0, 0x10000} {
		if _, err := EncodeBlob(strings.Repeat("n", n), []byte("p")); err == nil {
			t.Fatalf("name length %d accepted", n)
		}
	}
}

func TestSealedPath(t *testing.T) {
	got := SealedPath("/h", "m1")
	if want := filepath.Join("/h", ".nvolt", "pq", "m1.sealed"); got != want {
		t.Fatalf("%s != %s", got, want)
	}
}

func TestWriteSealedPerms(t *testing.T) {
	home := t.TempDir()
	p := SealedPath(home, "m1")
	if err := WriteSealed(p, []byte("blob1")); err != nil {
		t.Fatal(err)
	}
	if err := WriteSealed(p, []byte("blob2")); err != nil { // replace
		t.Fatal(err)
	}
	if b, err := os.ReadFile(p); err != nil || string(b) != "blob2" {
		t.Fatalf("content %q %v", b, err)
	}
	es, _ := os.ReadDir(filepath.Dir(p))
	if len(es) != 1 {
		t.Fatalf("temp files left: %v", es)
	}
	if runtime.GOOS == "windows" {
		return
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != FileMode {
		t.Fatalf("file mode %v", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(filepath.Dir(p)); fi.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v", fi.Mode().Perm())
	}
}

// rc2 item 25 F: an existing, too-open parent directory is tightened.
func TestWriteSealedTightensExistingDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no unix mode bits")
	}
	home := t.TempDir()
	p := SealedPath(home, "m1")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := WriteSealed(p, []byte("blob")); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Dir(p)); fi.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v, want 0700", fi.Mode().Perm())
	}
}
