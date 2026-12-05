package keyprovider

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/iluxav/nvolt/internal/testguard"
)

// The "fido2" seed sealer: AES-256-GCM under a key derived from a FIDO2
// hmac-secret (WebAuthn PRF) output of a security key (YubiKey). This file
// holds the device-independent logic, written against the hmacSecretDevice
// seam so it builds and is unit-tested everywhere; seal_fido2_windows.go
// binds the seam to webauthn.dll.
//
// Payload (inside the core "NVPQ1"|len|"fido2" framing, never built here):
//
//	0x01 | uint16 big-endian len(credID) | credID | 32-byte salt |
//	12-byte nonce | GCM ciphertext | 16-byte tag
//
// key = HKDF-SHA256(ikm = 32-byte hmac-secret output, salt = nil,
// info = "nvolt/seal/fido2|" + machineID); GCM AAD = every byte before the
// nonce (version | len | credID | salt). A new random salt is drawn per Seal.
//
// Bound blobs (item 20G, core "NVPQ2" framing; SealBound/UnsealBound):
// version byte 0x02, same layout; GCM AAD = the core bound-blob header
// (machine ID + pq fingerprint) || every payload byte before the nonce. A
// 0x02 payload is refused by Unseal and a 0x01 payload by UnsealBound.

const (
	fido2SealerName    = "fido2"
	fido2RPID          = "nvolt.local"
	fido2InfoPrefix    = "nvolt/seal/fido2|"
	fido2Version       = 0x01
	fido2VersionBound  = 0x02
	fido2SaltSize      = 32
	fido2NonceSize     = 12
	fido2TagSize       = 16
	fido2HMACSecretLen = 32
	fido2MaxCredIDLen  = 0xffff
)

// errFIDO2CredentialMissing marks a hmacSecretDevice.Derive error meaning
// "the security key does not hold this credential" (deleted, key reset, or
// another key), as opposed to a cancelled prompt or a missing device. Only
// it is reported as an unrecoverable seed (Review Focus 1).
var errFIDO2CredentialMissing = errors.New("FIDO2 credential not found on the security key")

// realFIDO2Guard runs first in the real FIDO2 calls (webauthnDevice.Create
// and Derive in seal_fido2_windows.go, which open a Windows Security prompt
// for the user's security key; the libfido2 backend's device list, open,
// MakeCredential and GetAssertion in seal_fido2_libfido2.go). In a test
// binary (the internal/testguard marker, set by internal/testhome.Main and
// inherited by the processes a test starts) it panics instead, so a test
// can never prompt for or register a credential on real hardware; tests use
// SetFIDO2SealerForTest or a fake hmacSecretDevice / ctapBackend.
// NVOLT_TEST_REAL_FIDO2=1 is the explicit opt-in for a manual hardware test.
// Not testing.Testing(): package testing must not be linked into pqvolt.
func realFIDO2Guard(op string) {
	if testguard.RealFIDO2Allowed() {
		return
	}
	panic("fido2 sealer: real FIDO2 " + op + " called from a test (it would prompt for the user's security key); " +
		"use keyprovider.SetFIDO2SealerForTest or a fake hmacSecretDevice, or set NVOLT_TEST_REAL_FIDO2=1 to opt in")
}

// secretHolder is a device that keeps a secret (the libfido2 path's FIDO2
// PIN) between the calls of one Seal or Unseal.
type secretHolder interface{ forgetSecrets() }

// forgetSecrets wipes what the device kept for the operation that just
// ended (on success too), so the PIN does not live as long as the sealer.
func (s *fido2Sealer) forgetSecrets() {
	if h, ok := s.dev.(secretHolder); ok {
		h.forgetSecrets()
	}
}

// hmacSecretDevice is the FIDO2 surface the sealer needs.
type hmacSecretDevice interface {
	// Create makes one hmac-secret credential for rpID/user (touch + PIN)
	// and returns its credential ID.
	Create(rpID, user string) (credID []byte, err error)
	// Derive returns the 32-byte hmac-secret output of credID for salt
	// (touch + PIN). A missing credential wraps errFIDO2CredentialMissing.
	Derive(credID, salt []byte) ([]byte, error)
}

// fido2Sealer implements seal.Sealer ("fido2").
type fido2Sealer struct {
	dev       hmacSecretDevice
	machineID string
	credID    []byte // known credential; nil => the first Seal creates one
	supplied  bool   // credID came from the caller, not from this sealer's Create
	// rand is the source of salts and nonces (nil: crypto/rand). Only the
	// fixed cross-platform vectors (testdata/fido2) set it.
	rand io.Reader
}

func (s *fido2Sealer) random(b []byte) error {
	if s.rand == nil {
		_, err := rand.Read(b)
		return err
	}
	_, err := io.ReadFull(s.rand, b)
	return err
}

// newFIDO2Sealer binds the sealer logic to dev for machineID. credID, when
// non-nil, is an existing credential that Seal reuses instead of creating a
// new one (see NewFIDO2SealerWithCredential for when that is allowed). It
// never touches the device.
func newFIDO2Sealer(dev hmacSecretDevice, machineID string, credID []byte) (*fido2Sealer, error) {
	if machineID == "" {
		return nil, errors.New("fido2 sealer: empty machine ID")
	}
	if credID != nil && (len(credID) == 0 || len(credID) > fido2MaxCredIDLen) {
		return nil, fmt.Errorf("fido2 sealer: credential ID length %d out of range", len(credID))
	}
	s := &fido2Sealer{dev: dev, machineID: machineID}
	if credID != nil {
		s.credID = append([]byte(nil), credID...)
		s.supplied = true
	}
	return s, nil
}

func (*fido2Sealer) Name() string { return fido2SealerName }

// key derives the AES-256 key from credID's hmac-secret output for salt.
func (s *fido2Sealer) key(credID, salt []byte) ([]byte, error) {
	out, err := s.dev.Derive(credID, salt)
	if err != nil {
		return nil, err
	}
	if len(out) != fido2HMACSecretLen {
		return nil, fmt.Errorf("fido2 sealer: security key returned %d bytes of hmac-secret output, want %d",
			len(out), fido2HMACSecretLen)
	}
	return hkdf.Key(sha256.New, out, nil, fido2InfoPrefix+s.machineID, 32)
}

func newFIDO2GCM(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// Seal encrypts seed. With no known credential it creates exactly one
// (RP ID nvolt.local, user = machine ID) and remembers it, so a second Seal
// on the same sealer reuses it. With a caller-supplied credential that the
// key no longer holds it fails (no silent fallback to a new credential): the
// caller must build the sealer with NewFIDO2Sealer instead.
func (s *fido2Sealer) Seal(seed []byte) ([]byte, error) { return s.seal(seed, fido2Version, nil) }

// SealBound seals into a version-0x02 payload whose AAD starts with outer
// (the core bound-blob header).
func (s *fido2Sealer) SealBound(seed, outer []byte) ([]byte, error) {
	if len(outer) == 0 {
		return nil, errors.New("fido2 sealer: empty binding")
	}
	return s.seal(seed, fido2VersionBound, outer)
}

// UnsealBound opens a version-0x02 payload sealed with the same outer header.
func (s *fido2Sealer) UnsealBound(payload, outer []byte) ([]byte, error) {
	if len(outer) == 0 {
		return nil, errors.New("fido2 sealer: empty binding")
	}
	return s.unseal(payload, fido2VersionBound, outer)
}

func (s *fido2Sealer) seal(seed []byte, version byte, outer []byte) ([]byte, error) {
	defer s.forgetSecrets()
	if len(seed) == 0 {
		return nil, errors.New("fido2 sealer: empty seed")
	}
	if s.credID == nil {
		id, err := s.dev.Create(fido2RPID, s.machineID)
		if err != nil {
			return nil, fmt.Errorf("fido2 sealer: create credential: %w", err)
		}
		if len(id) == 0 || len(id) > fido2MaxCredIDLen {
			return nil, fmt.Errorf("fido2 sealer: security key returned a %d-byte credential ID", len(id))
		}
		s.credID = append([]byte(nil), id...)
	}
	header := make([]byte, 0, 3+len(s.credID)+fido2SaltSize)
	header = append(header, version)
	header = binary.BigEndian.AppendUint16(header, uint16(len(s.credID)))
	header = append(header, s.credID...)
	salt := make([]byte, fido2SaltSize)
	if err := s.random(salt); err != nil {
		return nil, err
	}
	header = append(header, salt...)

	key, err := s.key(s.credID, salt)
	if err != nil {
		if s.supplied && errors.Is(err, errFIDO2CredentialMissing) {
			return nil, fmt.Errorf("fido2 sealer: the given FIDO2 credential is not on this security key "+
				"(deleted, the key was reset, or this is another key); seal with a fresh credential "+
				"(NewFIDO2Sealer, as `pqvolt machine upgrade --force` does) instead of reusing it (%w)", err)
		}
		return nil, fmt.Errorf("fido2 sealer: derive sealing key: %w", err)
	}
	g, err := newFIDO2GCM(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, fido2NonceSize)
	if err := s.random(nonce); err != nil {
		return nil, err
	}
	out := append(header, nonce...)
	return g.Seal(out, nonce, seed, append(append([]byte{}, outer...), header...)), nil
}

// fido2Header is a parsed payload.
type fido2Header struct {
	aad, credID, salt, nonce, ct []byte
}

// parseFIDO2Payload checks every length; it never panics on short or
// corrupt input (Review Focus 5).
func parseFIDO2Payload(p []byte) (fido2Header, error) {
	var h fido2Header
	if len(p) < 3 {
		return h, fmt.Errorf("fido2 sealer: truncated payload (%d bytes)", len(p))
	}
	if p[0] != fido2Version && p[0] != fido2VersionBound {
		return h, fmt.Errorf("fido2 sealer: unsupported payload version %d", p[0])
	}
	n := int(binary.BigEndian.Uint16(p[1:3]))
	if n == 0 {
		return h, errors.New("fido2 sealer: empty credential ID in payload")
	}
	end := 3 + n + fido2SaltSize
	if len(p) < end+fido2NonceSize+fido2TagSize+1 {
		return h, fmt.Errorf("fido2 sealer: truncated payload (%d bytes, credential ID %d bytes)", len(p), n)
	}
	h.aad = p[:end]
	h.credID = p[3 : 3+n]
	h.salt = p[3+n : end]
	h.nonce = p[end : end+fido2NonceSize]
	h.ct = p[end+fido2NonceSize:]
	return h, nil
}

// FIDO2CredentialID returns the credential ID stored in a fido2 sealer
// payload (the part after the core "NVPQ1"|len|"fido2" header, as returned
// by seal.DecodeBlob), for NewFIDO2SealerWithCredential. Only use it to
// re-seal when that same blob has just unsealed successfully in the same run
// (the credential is proven present). `machine upgrade --force` recovery
// (e.g. after a YubiKey FIDO reset) must NOT reuse it: it uses
// NewFIDO2Sealer, which creates a fresh non-resident credential (no slot
// used on the key).
func FIDO2CredentialID(payload []byte) ([]byte, error) {
	h, err := parseFIDO2Payload(payload)
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), h.credID...), nil
}

// Unseal decrypts a payload produced by Seal, using the credential named in
// the payload. It never creates a credential.
func (s *fido2Sealer) Unseal(payload []byte) ([]byte, error) {
	return s.unseal(payload, fido2Version, nil)
}

func (s *fido2Sealer) unseal(payload []byte, version byte, outer []byte) ([]byte, error) {
	defer s.forgetSecrets()
	h, err := parseFIDO2Payload(payload)
	if err != nil {
		return nil, err
	}
	if payload[0] != version {
		return nil, fmt.Errorf("fido2 sealer: payload version %d where %d was expected (bound and unbound blobs are not interchangeable)", payload[0], version)
	}
	key, err := s.key(h.credID, h.salt)
	if err != nil {
		if errors.Is(err, errFIDO2CredentialMissing) {
			return nil, fmt.Errorf("fido2 sealer: the FIDO2 credential is no longer on this security key "+
				"(deleted, the key was reset, or this is another key), so the sealed seed is unrecoverable; "+
				"re-run `pqvolt machine upgrade --force` after another machine re-grants access (%w)", err)
		}
		return nil, fmt.Errorf("fido2 sealer: derive sealing key: %w", err)
	}
	g, err := newFIDO2GCM(key)
	if err != nil {
		return nil, err
	}
	seed, err := g.Open(nil, h.nonce, h.ct, append(append([]byte{}, outer...), h.aad...))
	if err != nil {
		return nil, errors.New("fido2 sealer: unseal failed (wrong machine or corrupted blob)")
	}
	return seed, nil
}

// minWebAuthnAPIVersion is the first webauthn.dll API version whose
// GetAssertion options (v6) carry hmac-secret/PRF salts and whose assertion
// (v3) returns the output. See docs/superpowers/notes/2026-12-C-webauthn-notes.md.
const minWebAuthnAPIVersion = 4

// checkWebAuthnAPIVersion is the Review Focus 2 gate. present=false means
// webauthn.dll or WebAuthNGetApiVersionNumber is missing.
func checkWebAuthnAPIVersion(v uint32, present bool) error {
	const need = "the fido2 sealer needs Windows WebAuthn API version 4 or later " +
		"(Windows 11 22H2, build 22621, or newer) for the hmac-secret/PRF extension"
	if !present {
		return &fallbackError{reason: need + "; this Windows has no WebAuthn API (webauthn.dll); update Windows"}
	}
	if v < minWebAuthnAPIVersion {
		return &fallbackError{reason: fmt.Sprintf("%s; this Windows reports version %d; update Windows", need, v)}
	}
	return nil
}

// gatedDevice checks the WebAuthn API version before every device call, so
// an old webauthn.dll is refused before any credential is created.
type gatedDevice struct {
	dev        hmacSecretDevice
	apiVersion func() (v uint32, present bool)
}

func (g gatedDevice) check() error { return checkWebAuthnAPIVersion(g.apiVersion()) }

func (g gatedDevice) Create(rpID, user string) ([]byte, error) {
	if err := g.check(); err != nil {
		return nil, err
	}
	return g.dev.Create(rpID, user)
}

func (g gatedDevice) Derive(credID, salt []byte) ([]byte, error) {
	if err := g.check(); err != nil {
		return nil, err
	}
	return g.dev.Derive(credID, salt)
}
