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
	// softwareKeyInfo keys the sealer from canonical private key material
	// (a machine whose key is an SSH key, referenced by path).
	softwareKeyInfo = "nvolt/seal/software-ssh"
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
	return newSoftware(rsaPrivPEM, softwareInfo)
}

// NewSoftwareKeySealer is the software sealer of a machine whose classical
// key is an SSH private key referenced by path (rc2 item 20C): AES-256-GCM
// under HKDF-SHA256(keyMaterial, info "nvolt/seal/software-ssh").
//
// keyMaterial is the canonical private key, not the file: the PKCS#8 DER of
// the converted key (sshkey.Key.PKCS8: the RSA key, the ECDH key of an ECDSA
// key, the X25519 key of an ssh-ed25519 key). A passphrase change, a new
// comment or re-encoding the SSH file therefore keeps the sealing key. The
// distinct info keeps it apart from NewSoftwareSealer even for equal input.
// The blob name stays "software" (pq_sealer software): which constructor
// applies follows from the machine's key source.
func NewSoftwareKeySealer(keyMaterial []byte) Sealer {
	return newSoftware(keyMaterial, softwareKeyInfo)
}

func newSoftware(ikm []byte, info string) Sealer {
	k, err := hkdf.Key(sha256.New, ikm, nil, info, 32)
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

// SealBound seals with aad (the bound-blob header, which names the sealer and
// carries the binding) as GCM AAD. Payload layout as Seal.
func (s softwareSealer) SealBound(seed, aad []byte) ([]byte, error) {
	if len(aad) == 0 {
		return nil, errors.New("seal: empty binding")
	}
	return softwareSealer{key: s.key, aad: aad}.Seal(seed)
}

// UnsealBound opens a SealBound payload under the same aad.
func (s softwareSealer) UnsealBound(payload, aad []byte) ([]byte, error) {
	if len(aad) == 0 {
		return nil, errors.New("seal: empty binding")
	}
	return softwareSealer{key: s.key, aad: aad}.Unseal(payload)
}
