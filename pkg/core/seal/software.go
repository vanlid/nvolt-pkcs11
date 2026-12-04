package seal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
)

const (
	softwareName = "software"
	softwareInfo = "nvolt/seal/software"
)

type softwareSealer struct{ key, aad []byte }

// NewSoftwareSealer seals with AES-256-GCM under HKDF-SHA256(rsaPrivPEM,
// info "nvolt/seal/software"). Theft exposure equals that of the key file.
//
// The key is derived from the PEM TEXT exactly as stored, not from the parsed
// key: re-encoding the private key file (other PEM type, line endings,
// PKCS#1 <-> PKCS#8) yields another sealing key and orphans the sealed seed
// (recover with `nvolt machine upgrade --force`).
//
// Payload = 12-byte nonce | ciphertext+tag. The blob header SealSeed puts in
// front ("NVPQ1"|len|"software") is the GCM AAD, so blobs are byte-identical
// to the earlier header-in-sealer format and the name stays authenticated.
func NewSoftwareSealer(rsaPrivPEM []byte) Sealer {
	k, err := hkdf.Key(sha256.New, rsaPrivPEM, nil, softwareInfo, 32)
	if err != nil { // cannot happen for a 32-byte output
		panic(err)
	}
	aad, err := EncodeBlob(softwareName, nil)
	if err != nil { // constant name
		panic(err)
	}
	return softwareSealer{key: k, aad: aad}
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
	return g.Seal(nonce, nonce, seed, s.aad), nil
}

func (s softwareSealer) Unseal(payload []byte) ([]byte, error) {
	g, err := s.gcm()
	if err != nil {
		return nil, err
	}
	if len(payload) < g.NonceSize()+g.Overhead() {
		return nil, errors.New("seal: truncated payload")
	}
	seed, err := g.Open(nil, payload[:g.NonceSize()], payload[g.NonceSize():], s.aad)
	if err != nil {
		return nil, errors.New("seal: unseal failed (wrong key or corrupted blob)")
	}
	return seed, nil
}
