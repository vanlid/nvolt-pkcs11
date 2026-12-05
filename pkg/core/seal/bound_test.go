package seal

import (
	"bytes"
	"crypto/mlkem"
	"crypto/rand"
	"strings"
	"testing"
)

func newSeed(t *testing.T) ([]byte, string) {
	t.Helper()
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	seed := dk.Bytes()
	fp, err := PQFingerprint(seed)
	if err != nil {
		t.Fatal(err)
	}
	return seed, fp
}

func softKey() Sealer {
	k := make([]byte, 32)
	rand.Read(k)
	return NewSoftwareSealer(k)
}

type plainSealer struct{}

func (plainSealer) Name() string                     { return "keychain" }
func (plainSealer) Seal(seed []byte) ([]byte, error) { return append([]byte{}, seed...), nil }
func (plainSealer) Unseal(p []byte) ([]byte, error)  { return append([]byte{}, p...), nil }

func TestBoundRoundTripAndLayout(t *testing.T) {
	s := softKey()
	seed, fp := newSeed(t)
	b := Binding{MachineID: "m-a", PQFingerprint: fp}
	blob, err := SealSeedBound(s, seed, b)
	if err != nil {
		t.Fatal(err)
	}
	if !IsBound(blob) || !bytes.HasPrefix(blob, []byte("NVPQ2\x00\x08software\x00")) {
		t.Fatalf("layout %q", blob[:24])
	}
	if bytes.Contains(blob, seed) {
		t.Fatal("seed in blob")
	}
	name, got, _, _, err := DecodeBoundBlob(blob)
	if err != nil || name != "software" || got != b {
		t.Fatalf("decode %q %+v %v", name, got, err)
	}
	back, err := UnsealSeedBound(s, blob, b)
	if err != nil || !bytes.Equal(back, seed) {
		t.Fatalf("unseal %v", err)
	}
	if back, err := UnsealSeedAny(s, blob, &b); err != nil || !bytes.Equal(back, seed) {
		t.Fatalf("any %v", err)
	}
	if n, err := BlobSealerName(blob); err != nil || n != "software" {
		t.Fatal(n, err)
	}
}

func TestBoundRefusals(t *testing.T) {
	s := softKey()
	seed, fp := newSeed(t)
	b := Binding{MachineID: "m-a", PQFingerprint: fp}
	blob, _ := SealSeedBound(s, seed, b)

	// another machine's file
	if _, err := UnsealSeedBound(s, blob, Binding{"m-b", fp}); err == nil || !strings.Contains(err.Error(), `belongs to machine "m-a", not "m-b"`) {
		t.Fatalf("other machine: %v", err)
	}
	// fingerprint mismatch
	_, fp2 := newSeed(t)
	if _, err := UnsealSeedBound(s, blob, Binding{"m-a", fp2}); err == nil || !strings.Contains(err.Error(), "is for pq key") {
		t.Fatalf("fp mismatch: %v", err)
	}
	// header rewritten to claim m-b: the AEAD (header is AAD) refuses
	forged, err := boundHeader("software", Binding{"m-b", fp})
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, payload, _ := DecodeBoundBlob(blob)
	if _, err := UnsealSeedBound(s, append(forged, payload...), Binding{"m-b", fp}); err == nil || !strings.Contains(err.Error(), "unseal failed") {
		t.Fatalf("forged header: %v", err)
	}
	// modified payload
	mod := append([]byte{}, blob...)
	mod[len(mod)-3] ^= 1
	if _, err := UnsealSeedBound(s, mod, b); err == nil {
		t.Fatal("modified blob accepted")
	}
	// wrong sealer key
	if _, err := UnsealSeedBound(softKey(), blob, b); err == nil {
		t.Fatal("wrong key accepted")
	}
	// bound blob needs a binding
	if _, err := UnsealSeedAny(s, blob, nil); err == nil {
		t.Fatal("bound blob without binding accepted")
	}
	// sealing a seed under someone else's fingerprint
	if _, err := SealSeedBound(s, seed, Binding{"m-a", fp2}); err == nil {
		t.Fatal("seed/fingerprint mismatch sealed")
	}
	// not bindable
	if _, err := SealSeedBound(plainSealer{}, seed, b); err == nil || !strings.Contains(err.Error(), "cannot publish") {
		t.Fatalf("keychain-like: %v", err)
	}
	// truncated / garbage
	for i := 0; i < len(blob)-1; i += 7 {
		if _, err := UnsealSeedBound(s, blob[:i], b); err == nil {
			t.Fatalf("truncated at %d accepted", i)
		}
	}
}

// Unbound NVPQ1 blobs written before item 20G stay readable, and a binding
// given for them is checked against the seed.
func TestUnboundStillReadable(t *testing.T) {
	s := softKey()
	seed, fp := newSeed(t)
	old, err := SealSeed(s, seed)
	if err != nil {
		t.Fatal(err)
	}
	if back, err := UnsealSeedAny(s, old, nil); err != nil || !bytes.Equal(back, seed) {
		t.Fatalf("legacy: %v", err)
	}
	if back, err := UnsealSeedAny(s, old, &Binding{"m", fp}); err != nil || !bytes.Equal(back, seed) {
		t.Fatalf("legacy with binding: %v", err)
	}
	_, fp2 := newSeed(t)
	if _, err := UnsealSeedAny(s, old, &Binding{"m", fp2}); err == nil {
		t.Fatal("legacy blob with wrong fingerprint accepted")
	}
	// a bound payload is not an unbound blob
	b, _ := SealSeedBound(s, seed, Binding{"m", fp})
	if _, err := UnsealSeed(s, b); err == nil {
		t.Fatal("bound blob opened as NVPQ1")
	}
}
