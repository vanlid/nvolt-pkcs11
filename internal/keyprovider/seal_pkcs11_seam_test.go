package keyprovider

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/seal"
)

// fakeAESToken is an in-memory aesToken: secret keys by label, real
// AES-GCM in software (honouring the caller's IV and AAD), and switches to
// make the token reject AES-256 / AES-128 generation or GCM like a limited
// TPM would.
type fakeAESToken struct {
	keys      map[string][]byte // label -> key bytes
	handles   []string          // handle-1 -> label
	genCalls  []int             // bits of every GenerateAESKey call
	reject    map[int]error     // bits -> generation error
	gcmErr    error             // returned by Encrypt/Decrypt when set
	weak      map[string]error  // label -> VerifySealingKey error
	lastIV    []byte
	lastAAD   []byte
	findCalls int
}

func newFakeAESToken() *fakeAESToken {
	return &fakeAESToken{keys: map[string][]byte{}, reject: map[int]error{}, weak: map[string]error{}}
}

func (f *fakeAESToken) FindSecretKey(label string) (uintptr, bool, error) {
	f.findCalls++
	for i, l := range f.handles {
		if l == label {
			return uintptr(i + 1), true, nil
		}
	}
	return 0, false, nil
}

func (f *fakeAESToken) GenerateAESKey(label string, bits int) (uintptr, error) {
	f.genCalls = append(f.genCalls, bits)
	if err := f.reject[bits]; err != nil {
		return 0, err
	}
	k := bytes.Repeat([]byte{byte(len(f.handles) + 1)}, bits/8)
	f.keys[label] = k
	f.handles = append(f.handles, label)
	return uintptr(len(f.handles)), nil
}

func (f *fakeAESToken) VerifySealingKey(key uintptr) error {
	if key == 0 || int(key) > len(f.handles) {
		return errors.New("fake: bad key handle")
	}
	return f.weak[f.handles[key-1]]
}

func (f *fakeAESToken) aead(key uintptr) (cipher.AEAD, error) {
	if key == 0 || int(key) > len(f.handles) {
		return nil, errors.New("fake: bad key handle")
	}
	b, err := aes.NewCipher(f.keys[f.handles[key-1]])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func (f *fakeAESToken) EncryptAESGCM(key uintptr, iv, aad, pt []byte) ([]byte, error) {
	if f.gcmErr != nil {
		return nil, f.gcmErr
	}
	f.lastIV, f.lastAAD = bytes.Clone(iv), bytes.Clone(aad)
	g, err := f.aead(key)
	if err != nil {
		return nil, err
	}
	return g.Seal(nil, iv, pt, aad), nil
}

func (f *fakeAESToken) DecryptAESGCM(key uintptr, iv, aad, ct []byte) ([]byte, error) {
	if f.gcmErr != nil {
		return nil, f.gcmErr
	}
	g, err := f.aead(key)
	if err != nil {
		return nil, err
	}
	return g.Open(nil, iv, ct, aad)
}

var pkcs11TestSeed = bytes.Repeat([]byte{0x5A}, 64)

func unsupported(what string) error { return fmt.Errorf("fake %s: %w", what, errTokenUnsupported) }

func mustTokenSealer(t *testing.T, tok aesToken, machineID string, warn *bytes.Buffer) *pkcs11Sealer {
	t.Helper()
	s, err := newTokenSealer(tok, machineID, warn)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestPKCS11SealerNameIsTPM(t *testing.T) {
	s := mustTokenSealer(t, newFakeAESToken(), "m1", &bytes.Buffer{})
	if s.Name() != "tpm" {
		t.Fatalf("Name() = %q, want tpm", s.Name())
	}
}

func TestNewTokenSealerRejectsEmptyMachineID(t *testing.T) {
	if _, err := newTokenSealer(newFakeAESToken(), "", &bytes.Buffer{}); err == nil {
		t.Fatal("empty machine ID accepted (sealing key label would not be per machine)")
	}
}

// TestPKCS11SealerSeamRoundTrip: payload = 12-byte IV | ct+16-byte tag, the
// IV handed to the token is the payload prefix, the AAD is
// "nvolt/seal/tpm|"+machineID, and the core framing round-trips.
func TestPKCS11SealerSeamRoundTrip(t *testing.T) {
	tok := newFakeAESToken()
	var warn bytes.Buffer
	s := mustTokenSealer(t, tok, "m1", &warn)
	blob, err := seal.SealSeed(s, pkcs11TestSeed)
	if err != nil {
		t.Fatal(err)
	}
	name, payload, err := seal.DecodeBlob(blob)
	if err != nil || name != "tpm" {
		t.Fatalf("blob name %q err %v", name, err)
	}
	if len(payload) != 12+len(pkcs11TestSeed)+16 {
		t.Fatalf("payload length %d, want %d", len(payload), 12+len(pkcs11TestSeed)+16)
	}
	if !bytes.Equal(tok.lastIV, payload[:12]) {
		t.Fatal("payload does not start with the IV passed to the token")
	}
	if string(tok.lastAAD) != "nvolt/seal/tpm|m1" {
		t.Fatalf("AAD = %q", tok.lastAAD)
	}
	got, err := seal.UnsealSeed(s, blob)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, pkcs11TestSeed) {
		t.Fatal("round trip mismatch")
	}
	if warn.Len() != 0 {
		t.Fatalf("unexpected warning with AES-256: %q", warn.String())
	}
	if fmt.Sprint(tok.genCalls) != "[256]" {
		t.Fatalf("generation calls %v, want [256]", tok.genCalls)
	}
	if _, ok, _ := tok.FindSecretKey("nvolt-pq-seal-m1"); !ok {
		t.Fatal("sealing key not labeled nvolt-pq-seal-<machineID>")
	}
}

func TestPKCS11SealerFreshIVPerSeal(t *testing.T) {
	s := mustTokenSealer(t, newFakeAESToken(), "m1", &bytes.Buffer{})
	a, err := s.Seal(pkcs11TestSeed)
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.Seal(pkcs11TestSeed)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a[:12], b[:12]) {
		t.Fatal("IV reused across seals")
	}
}

// TestPKCS11SealerSeamReusesKey: Seal finds the labeled key and generates
// only when it is absent.
func TestPKCS11SealerSeamReusesKey(t *testing.T) {
	tok := newFakeAESToken()
	for i := 0; i < 3; i++ {
		s := mustTokenSealer(t, tok, "m1", &bytes.Buffer{})
		if _, err := s.Seal(pkcs11TestSeed); err != nil {
			t.Fatal(err)
		}
	}
	if len(tok.genCalls) != 1 {
		t.Fatalf("generated %d keys for one machine, want 1", len(tok.genCalls))
	}
}

// TestAES128FallbackWarns: a token that rejects AES-256 generation as
// unsupported gets an AES-128 key and the exact warning.
func TestAES128FallbackWarns(t *testing.T) {
	tok := newFakeAESToken()
	tok.reject[256] = unsupported("CKR_KEY_SIZE_RANGE")
	var warn bytes.Buffer
	s := mustTokenSealer(t, tok, "m1", &warn)
	payload, err := s.Seal(pkcs11TestSeed)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(tok.genCalls) != "[256 128]" {
		t.Fatalf("generation calls %v, want [256 128]", tok.genCalls)
	}
	const want = "TPM supports only AES-128 for sealing (≈64-bit post-quantum margin)"
	if !strings.Contains(warn.String(), want) {
		t.Fatalf("warning %q does not contain %q", warn.String(), want)
	}
	got, err := s.Unseal(payload)
	if err != nil || !bytes.Equal(got, pkcs11TestSeed) {
		t.Fatalf("AES-128 round trip: %v", err)
	}
	// The key now exists: a later Seal reuses it and does not warn again.
	warn.Reset()
	if _, err := s.Seal(pkcs11TestSeed); err != nil {
		t.Fatal(err)
	}
	if len(tok.genCalls) != 2 || warn.Len() != 0 {
		t.Fatalf("re-seal regenerated or re-warned: gens %v warn %q", tok.genCalls, warn.String())
	}
}

// TestAESUnsupportedSuggestsSoftware: no AES at all -> error naming
// --sealer software, nothing sealed.
func TestAESUnsupportedSuggestsSoftware(t *testing.T) {
	tok := newFakeAESToken()
	tok.reject[256] = unsupported("CKR_MECHANISM_INVALID")
	tok.reject[128] = unsupported("CKR_MECHANISM_INVALID")
	var warn bytes.Buffer
	s := mustTokenSealer(t, tok, "m1", &warn)
	_, err := s.Seal(pkcs11TestSeed)
	if err == nil || !strings.Contains(err.Error(), "--sealer software") {
		t.Fatalf("err = %v, want a --sealer software suggestion", err)
	}
	if warn.Len() != 0 {
		t.Fatalf("warned although no AES-128 key was created: %q", warn.String())
	}
}

// TestAES256HardErrorDoesNotDowngrade: a failure that is not a capability
// error (device error, session problem) must not silently drop to AES-128.
func TestAES256HardErrorDoesNotDowngrade(t *testing.T) {
	tok := newFakeAESToken()
	tok.reject[256] = errors.New("C_GenerateKey: CKR_DEVICE_ERROR")
	s := mustTokenSealer(t, tok, "m1", &bytes.Buffer{})
	if _, err := s.Seal(pkcs11TestSeed); err == nil || !strings.Contains(err.Error(), "CKR_DEVICE_ERROR") {
		t.Fatalf("err = %v, want the device error", err)
	}
	if fmt.Sprint(tok.genCalls) != "[256]" {
		t.Fatalf("generation calls %v, want only [256]", tok.genCalls)
	}
}

func TestGCMUnsupportedSuggestsSoftware(t *testing.T) {
	tok := newFakeAESToken()
	tok.gcmErr = unsupported("CKR_MECHANISM_INVALID")
	s := mustTokenSealer(t, tok, "m1", &bytes.Buffer{})
	if _, err := s.Seal(pkcs11TestSeed); err == nil || !strings.Contains(err.Error(), "--sealer software") {
		t.Fatalf("err = %v, want a --sealer software suggestion", err)
	}
}

// TestPKCS11SealerRefusesWeakFoundKey: an existing key under the label that
// is extractable or not sensitive is refused (and not deleted, nothing new
// generated); the error names the label and suggests the software sealer.
func TestPKCS11SealerRefusesWeakFoundKey(t *testing.T) {
	tok := newFakeAESToken()
	label := tpmSealKeyLabel("m1")
	if _, err := tok.GenerateAESKey(label, 256); err != nil {
		t.Fatal(err)
	}
	tok.genCalls = nil
	tok.weak[label] = errors.New("CKA_EXTRACTABLE is not false")
	s := mustTokenSealer(t, tok, "m1", &bytes.Buffer{})
	_, err := s.Seal(pkcs11TestSeed)
	if err == nil {
		t.Fatal("sealed under a weak key")
	}
	for _, want := range []string{label, "non-extractable", "CKA_EXTRACTABLE is not false", suggestSoftware} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q", err, want)
		}
	}
	if len(tok.genCalls) != 0 || len(tok.handles) != 1 {
		t.Fatalf("weak key replaced: gens %v handles %v", tok.genCalls, tok.handles)
	}
}

// TestPKCS11SealerUnsealMissingKey: Unseal never generates; a missing key
// means the seed is unrecoverable on this token, with the recovery command.
func TestPKCS11SealerUnsealMissingKey(t *testing.T) {
	tok := newFakeAESToken()
	s := mustTokenSealer(t, tok, "m1", &bytes.Buffer{})
	_, err := s.Unseal(make([]byte, 12+64+16))
	if err == nil {
		t.Fatal("unseal without a key succeeded")
	}
	for _, want := range []string{"unrecoverable", "nvolt machine upgrade --force", "nvolt-pq-seal-m1"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("err %q lacks %q", err, want)
		}
	}
	if len(tok.genCalls) != 0 {
		t.Fatal("Unseal generated a key")
	}
}

// TestPKCS11SealerPerMachineLabels (Review Focus 3): two machines on one
// token get distinct keys and cannot open each other's payloads.
func TestPKCS11SealerPerMachineLabels(t *testing.T) {
	tok := newFakeAESToken()
	s1 := mustTokenSealer(t, tok, "m1", &bytes.Buffer{})
	s2 := mustTokenSealer(t, tok, "m2", &bytes.Buffer{})
	p1, err := s1.Seal(pkcs11TestSeed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s2.Seal(pkcs11TestSeed); err != nil {
		t.Fatal(err)
	}
	if len(tok.genCalls) != 2 {
		t.Fatalf("want one key per machine, got %d generations", len(tok.genCalls))
	}
	for _, l := range []string{"nvolt-pq-seal-m1", "nvolt-pq-seal-m2"} {
		if _, ok, _ := tok.FindSecretKey(l); !ok {
			t.Fatalf("missing key %q", l)
		}
	}
	if _, err := s2.Unseal(p1); err == nil {
		t.Fatal("machine m2 unsealed machine m1's payload")
	}
}

// TestPKCS11SealerTruncatedOrCorrupt (Review Focus 5): every short or
// corrupted payload is an error, never a panic.
func TestPKCS11SealerTruncatedOrCorrupt(t *testing.T) {
	tok := newFakeAESToken()
	s := mustTokenSealer(t, tok, "m1", &bytes.Buffer{})
	good, err := s.Seal(pkcs11TestSeed)
	if err != nil {
		t.Fatal(err)
	}
	for n := 0; n < len(good); n++ {
		if _, err := s.Unseal(good[:n]); err == nil {
			t.Fatalf("truncated payload (%d bytes) unsealed", n)
		}
	}
	if _, err := s.Unseal(nil); err == nil {
		t.Fatal("nil payload unsealed")
	}
	for i := range good {
		bad := bytes.Clone(good)
		bad[i] ^= 0x80
		if _, err := s.Unseal(bad); err == nil {
			t.Fatalf("payload with byte %d flipped unsealed", i)
		}
	}
	if _, err := s.Seal(nil); err == nil {
		t.Fatal("empty seed sealed")
	}
}
