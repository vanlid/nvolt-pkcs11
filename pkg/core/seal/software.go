package seal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
)

const (
	softwareName = "software"
	softwareInfo = "nvolt/seal/software"
)

type softwareSealer struct{ key []byte }

// NewSoftwareSealer seals with AES-256-GCM under HKDF-SHA256(rsaPrivPEM,
// info "nvolt/seal/software"). Theft exposure equals that of the key file.
// Payload = 12-byte nonce | ciphertext+tag; the blob header is the AAD.
func NewSoftwareSealer(rsaPrivPEM []byte) Sealer {
	k, err := hkdf.Key(sha256.New, rsaPrivPEM, nil, softwareInfo, 32)
	if err != nil { // cannot happen for a 32-byte output
		panic(err)
	}
	return softwareSealer{key: k}
}

func (softwareSealer) Name() string { return softwareName }

func (s softwareSealer) gcm() (cipher.AEAD, error) {
	b, err := aes.NewCipher(s.key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func (s softwareSealer) Seal(seed []byte) ([]byte, error) {
	g, err := s.gcm()
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	hdr := EncodeBlob(softwareName, nil)
	return append(hdr, g.Seal(nonce, nonce, seed, hdr)...), nil
}

func (s softwareSealer) Unseal(blob []byte) ([]byte, error) {
	name, payload, err := DecodeBlob(blob)
	if err != nil {
		return nil, err
	}
	if name != softwareName {
		return nil, fmt.Errorf("seal: blob sealed by %q, not %q", name, softwareName)
	}
	g, err := s.gcm()
	if err != nil {
		return nil, err
	}
	if len(payload) < g.NonceSize() {
		return nil, errors.New("seal: truncated payload")
	}
	hdr := blob[:len(blob)-len(payload)]
	seed, err := g.Open(nil, payload[:g.NonceSize()], payload[g.NonceSize():], hdr)
	if err != nil {
		return nil, errors.New("seal: unseal failed (wrong key or corrupted blob)")
	}
	return seed, nil
}
