package keyprovider

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/seal"
)

// fakeHMACSecretDevice mimics a FIDO2 authenticator with hmac-secret:
// every credential has its own random CredRandom and Derive returns
// HMAC-SHA256(CredRandom, salt), deterministic per (credential, salt).
type fakeHMACSecretDevice struct {
	creds       map[string][]byte // credID -> CredRandom
	createCalls []string          // "rpID|user" of every Create
	deriveCalls int
	deriveErr   error // returned by Derive when set
	outLen      int   // Derive output length (default 32)
}

func newFakeHMACSecretDevice() *fakeHMACSecretDevice {
	return &fakeHMACSecretDevice{creds: map[string][]byte{}}
}

func (f *fakeHMACSecretDevice) Create(rpID, user string) ([]byte, error) {
	f.createCalls = append(f.createCalls, rpID+"|"+user)
	id := make([]byte, 48) // YubiKey non-resident credential IDs are ~64 B; any length works
	secret := make([]byte, 32)
	rand.Read(id)
	rand.Read(secret)
	f.creds[string(id)] = secret
	return id, nil
}

func (f *fakeHMACSecretDevice) Derive(credID, salt []byte) ([]byte, error) {
	f.deriveCalls++
	if f.deriveErr != nil {
		return nil, f.deriveErr
	}
	secret, ok := f.creds[string(credID)]
	if !ok {
		return nil, fmt.Errorf("fake: %w", errFIDO2CredentialMissing)
	}
	m := hmac.New(sha256.New, secret)
	m.Write(salt)
	out := m.Sum(nil)
	if f.outLen > 0 {
		out = out[:f.outLen]
	}
	return out, nil
}

func fido2Seed() []byte {
	s := make([]byte, 64)
	for i := range s {
		s[i] = byte(i * 7)
	}
	return s
}

// fido2Parts splits a payload by the documented layout (test-side parser,
// independent of the implementation's).
func fido2Parts(t *testing.T, p []byte) (credID, salt, nonce, ct []byte) {
	t.Helper()
	if p[0] != 0x01 {
		t.Fatalf("version byte = %#x, want 0x01", p[0])
	}
	n := int(binary.BigEndian.Uint16(p[1:3]))
	credID = p[3 : 3+n]
	salt = p[3+n : 3+n+32]
	nonce = p[3+n+32 : 3+n+32+12]
	ct = p[3+n+32+12:]
	return
}

func TestFIDO2BlobRoundTripFakeDevice(t *testing.T) {
	dev := newFakeHMACSecretDevice()
	s, err := newFIDO2Sealer(dev, "m-123", nil)
	if err != nil {
		t.Fatal(err)
	}
	if s.Name() != "fido2" {
		t.Fatalf("Name() = %q, want fido2", s.Name())
	}
	if len(dev.createCalls) != 0 {
		t.Fatalf("constructor created a credential: %v", dev.createCalls)
	}
	seed := fido2Seed()
	blob, err := seal.SealSeed(s, seed)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"nvolt.local|m-123"}; fmt.Sprint(dev.createCalls) != fmt.Sprint(want) {
		t.Fatalf("Create calls = %v, want %v", dev.createCalls, want)
	}
	name, payload, err := seal.DecodeBlob(blob)
	if err != nil || name != "fido2" {
		t.Fatalf("DecodeBlob: %q %v", name, err)
	}
	credID, salt, _, ct := fido2Parts(t, payload)
	if _, ok := dev.creds[string(credID)]; !ok {
		t.Fatal("payload credential ID is not the created credential")
	}
	if bytes.Equal(salt, make([]byte, 32)) {
		t.Fatal("salt is all zero")
	}
	if len(ct) != len(seed)+16 {
		t.Fatalf("ciphertext+tag = %d bytes, want %d", len(ct), len(seed)+16)
	}
	if bytes.Contains(payload, seed[:16]) {
		t.Fatal("payload contains plaintext seed bytes")
	}

	// A fresh sealer (next process) unseals with only the payload.
	s2, err := newFIDO2Sealer(dev, "m-123", nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := seal.UnsealSeed(s2, blob)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, seed) {
		t.Fatal("round trip mismatch")
	}
	if len(dev.createCalls) != 1 {
		t.Fatalf("Unseal created a credential: %v", dev.createCalls)
	}
}

func TestFIDO2DifferentSaltPerSeal(t *testing.T) {
	dev := newFakeHMACSecretDevice()
	s, _ := newFIDO2Sealer(dev, "m-1", nil)
	p1, err := s.Seal(fido2Seed())
	if err != nil {
		t.Fatal(err)
	}
	p2, err := s.Seal(fido2Seed())
	if err != nil {
		t.Fatal(err)
	}
	c1, salt1, n1, _ := fido2Parts(t, p1)
	c2, salt2, n2, _ := fido2Parts(t, p2)
	if !bytes.Equal(c1, c2) {
		t.Fatal("second Seal on the same sealer used another credential")
	}
	if len(dev.createCalls) != 1 {
		t.Fatalf("two Seals created %d credentials, want 1", len(dev.createCalls))
	}
	if bytes.Equal(salt1, salt2) {
		t.Fatal("salt reused across Seal calls")
	}
	if bytes.Equal(n1, n2) {
		t.Fatal("nonce reused across Seal calls")
	}
	for _, p := range [][]byte{p1, p2} {
		if got, err := s.Unseal(p); err != nil || !bytes.Equal(got, fido2Seed()) {
			t.Fatalf("Unseal: %v", err)
		}
	}
}

// TestFIDO2CorruptHeader: every truncation and every single-byte flip of a
// valid payload, plus hand-made bad headers, is an error and never a panic
// (Review Focus 5).
func TestFIDO2CorruptHeader(t *testing.T) {
	dev := newFakeHMACSecretDevice()
	s, _ := newFIDO2Sealer(dev, "m-1", nil)
	good, err := s.Seal(fido2Seed())
	if err != nil {
		t.Fatal(err)
	}
	unseal := func(p []byte) (err error) {
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("PANIC: %v", r)
			}
		}()
		_, err = s.Unseal(p)
		return err
	}
	for n := 0; n < len(good); n++ {
		if err := unseal(good[:n]); err == nil || strings.HasPrefix(err.Error(), "PANIC") {
			t.Fatalf("truncated to %d bytes: err = %v", n, err)
		}
	}
	for i := range good {
		p := bytes.Clone(good)
		p[i] ^= 0x01
		if err := unseal(p); err == nil || strings.HasPrefix(err.Error(), "PANIC") {
			t.Fatalf("byte %d flipped: err = %v", i, err)
		}
	}
	cases := map[string][]byte{
		"nil":             nil,
		"version only":    {0x01},
		"version 0":       append([]byte{0x00}, good[1:]...),
		"version 2":       append([]byte{0x02}, good[1:]...),
		"credID len 0":    append([]byte{0x01, 0x00, 0x00}, good[3:]...),
		"credID len huge": append([]byte{0x01, 0xff, 0xff}, good[3:]...),
		"no ciphertext":   good[:len(good)-len(fido2Seed())-16],
		"tag only":        good[:len(good)-len(fido2Seed())],
	}
	for name, p := range cases {
		if err := unseal(p); err == nil || strings.HasPrefix(err.Error(), "PANIC") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if _, err := FIDO2CredentialID(good[:10]); err == nil {
		t.Error("FIDO2CredentialID accepted a truncated payload")
	}
}

// TestFIDO2CredentialMissingUnrecoverable: the credential is gone from the
// key (key reset) => the error says the seed is unrecoverable and how to
// recover (Review Focus 1).
func TestFIDO2CredentialMissingUnrecoverable(t *testing.T) {
	dev := newFakeHMACSecretDevice()
	s, _ := newFIDO2Sealer(dev, "m-1", nil)
	p, err := s.Seal(fido2Seed())
	if err != nil {
		t.Fatal(err)
	}
	dev.creds = map[string][]byte{} // YubiKey FIDO reset
	_, err = s.Unseal(p)
	if err == nil {
		t.Fatal("Unseal succeeded without the credential")
	}
	for _, want := range []string{"unrecoverable", "pqvolt machine upgrade --force", "re-grants access"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q", err, want)
		}
	}
	if len(dev.createCalls) != 1 {
		t.Fatal("Unseal created a credential")
	}

	// Any other device failure (cancelled PIN prompt, no key plugged in) is
	// NOT reported as unrecoverable.
	dev.deriveErr = errors.New("user cancelled")
	_, err = s.Unseal(p)
	if err == nil || strings.Contains(err.Error(), "unrecoverable") {
		t.Fatalf("non-missing device error reported as %v", err)
	}
}

func TestFIDO2WrongMachineID(t *testing.T) {
	dev := newFakeHMACSecretDevice()
	a, _ := newFIDO2Sealer(dev, "m-a", nil)
	p, err := a.Seal(fido2Seed())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := newFIDO2Sealer(dev, "m-b", nil)
	if _, err := b.Unseal(p); err == nil {
		t.Fatal("payload sealed for m-a opened as m-b")
	}
}

// TestFIDO2ReuseCredential: the credential ID read from a payload that has
// just unsealed is passed to a new sealer, which re-seals without creating
// another credential.
func TestFIDO2ReuseCredential(t *testing.T) {
	dev := newFakeHMACSecretDevice()
	s, _ := newFIDO2Sealer(dev, "m-1", nil)
	old, err := s.Seal(fido2Seed())
	if err != nil {
		t.Fatal(err)
	}
	credID, err := FIDO2CredentialID(old)
	if err != nil {
		t.Fatal(err)
	}
	want, _, _, _ := fido2Parts(t, old)
	if !bytes.Equal(credID, want) {
		t.Fatal("FIDO2CredentialID returned the wrong bytes")
	}
	r, err := newFIDO2Sealer(dev, "m-1", credID)
	if err != nil {
		t.Fatal(err)
	}
	p, err := r.Seal(fido2Seed())
	if err != nil {
		t.Fatal(err)
	}
	if len(dev.createCalls) != 1 {
		t.Fatalf("re-seal with a known credential created another (%d total)", len(dev.createCalls))
	}
	if got, _, _, _ := fido2Parts(t, p); !bytes.Equal(got, credID) {
		t.Fatal("re-seal did not use the given credential")
	}
	if _, err := newFIDO2Sealer(dev, "m-1", make([]byte, 0x10000)); err == nil {
		t.Fatal("accepted a credential ID longer than 65535 bytes")
	}
}

// TestFIDO2SuppliedCredentialMissing: a caller-supplied credential that the
// key no longer holds (YubiKey FIDO reset) makes Seal fail with an error
// pointing at a fresh credential; it never silently creates one, and a
// sealer built without a credential (the --force recovery path) still seals.
func TestFIDO2SuppliedCredentialMissing(t *testing.T) {
	dev := newFakeHMACSecretDevice()
	s, _ := newFIDO2Sealer(dev, "m-1", nil)
	old, err := s.Seal(fido2Seed())
	if err != nil {
		t.Fatal(err)
	}
	credID, err := FIDO2CredentialID(old)
	if err != nil {
		t.Fatal(err)
	}
	dev.creds = map[string][]byte{} // YubiKey FIDO reset

	r, _ := newFIDO2Sealer(dev, "m-1", credID)
	_, err = r.Seal(fido2Seed())
	if err == nil {
		t.Fatal("Seal with a credential missing from the key succeeded")
	}
	if !errors.Is(err, errFIDO2CredentialMissing) {
		t.Errorf("error does not wrap errFIDO2CredentialMissing: %v", err)
	}
	for _, want := range []string{"fresh credential", "NewFIDO2Sealer"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q", err, want)
		}
	}
	if len(dev.createCalls) != 1 {
		t.Fatalf("Seal silently created a credential (%d creates)", len(dev.createCalls))
	}

	fresh, _ := newFIDO2Sealer(dev, "m-1", nil)
	p, err := fresh.Seal(fido2Seed())
	if err != nil {
		t.Fatalf("fresh-credential Seal after reset: %v", err)
	}
	if len(dev.createCalls) != 2 {
		t.Fatalf("fresh sealer made %d creates in total, want 2", len(dev.createCalls))
	}
	if got, err := fresh.Unseal(p); err != nil || !bytes.Equal(got, fido2Seed()) {
		t.Fatalf("Unseal after fresh Seal: %v", err)
	}
}

func TestFIDO2BadInputs(t *testing.T) {
	dev := newFakeHMACSecretDevice()
	if _, err := newFIDO2Sealer(dev, "", nil); err == nil {
		t.Fatal("empty machine ID accepted")
	}
	s, _ := newFIDO2Sealer(dev, "m-1", nil)
	if _, err := s.Seal(nil); err == nil {
		t.Fatal("empty seed sealed")
	}
	dev.outLen = 16
	if _, err := s.Seal(fido2Seed()); err == nil || !strings.Contains(err.Error(), "32") {
		t.Fatalf("16-byte hmac-secret output accepted: %v", err)
	}
}

// TestWebAuthnAPIGate: the webauthn.dll API version gate (Review Focus 2).
func TestWebAuthnAPIGate(t *testing.T) {
	for _, tc := range []struct {
		v       uint32
		present bool
		ok      bool
	}{
		{0, false, false}, {1, true, false}, {3, true, false}, {4, true, true}, {9, true, true},
	} {
		err := checkWebAuthnAPIVersion(tc.v, tc.present)
		if (err == nil) != tc.ok {
			t.Fatalf("v%d present=%v: err = %v", tc.v, tc.present, err)
		}
		if err != nil {
			for _, want := range []string{"Windows 11", "build 22621", "--sealer software"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("gate error %q lacks %q", err, want)
				}
			}
		}
	}
}

// TestWebAuthnGateBeforeCreate: with too old a webauthn.dll the gated
// device refuses before any credential is created.
func TestWebAuthnGateBeforeCreate(t *testing.T) {
	dev := newFakeHMACSecretDevice()
	g := gatedDevice{dev: dev, apiVersion: func() (uint32, bool) { return 3, true }}
	s, _ := newFIDO2Sealer(g, "m-1", nil)
	if _, err := s.Seal(fido2Seed()); err == nil || !strings.Contains(err.Error(), "build 22621") {
		t.Fatalf("Seal on API v3: %v", err)
	}
	if len(dev.createCalls) != 0 || dev.deriveCalls != 0 {
		t.Fatalf("device used despite the gate: create=%d derive=%d", len(dev.createCalls), dev.deriveCalls)
	}
	g.apiVersion = func() (uint32, bool) { return 4, true }
	s, _ = newFIDO2Sealer(g, "m-1", nil)
	if _, err := s.Seal(fido2Seed()); err != nil {
		t.Fatal(err)
	}
}

// TestRealFIDO2GuardPanicsInTests: the guard in front of the real WebAuthn
// calls refuses in a test binary unless NVOLT_TEST_REAL_FIDO2=1.
func TestRealFIDO2GuardPanicsInTests(t *testing.T) {
	t.Setenv("NVOLT_TEST_REAL_FIDO2", "")
	if !realFIDO2GuardPanics() {
		t.Fatal("realFIDO2Guard did not panic in a test binary")
	}
	t.Setenv("NVOLT_TEST_REAL_FIDO2", "1")
	if realFIDO2GuardPanics() {
		t.Fatal("realFIDO2Guard panicked with NVOLT_TEST_REAL_FIDO2=1")
	}
}

func realFIDO2GuardPanics() (panicked bool) {
	defer func() { panicked = recover() != nil }()
	realFIDO2Guard("test")
	return false
}
