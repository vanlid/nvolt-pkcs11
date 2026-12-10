package types

import "time"

// EncryptedSecret represents an encrypted secret value
type EncryptedSecret struct {
	Version int    `json:"version"`
	Data    string `json:"data"`  // base64 encoded ciphertext
	Nonce   string `json:"nonce"` // base64 encoded IV
	Tag     string `json:"tag"`   // base64 encoded auth tag
}

// WrappedKey represents a master key wrapped for a specific machine
type WrappedKey struct {
	MachineID            string    `json:"machine_id"`
	PublicKeyFingerprint string    `json:"public_key_fingerprint"`
	WrappedKey           string    `json:"wrapped_key"` // base64 encoded
	GrantedBy            string    `json:"granted_by"`
	GrantedAt            time.Time `json:"granted_at"`
}

// MachineInfo represents a machine's public key and metadata
type MachineInfo struct {
	ID          string     `json:"id"`
	PublicKey   string     `json:"public_key"`  // PEM format
	Fingerprint string     `json:"fingerprint"` // SHA256 hash
	Hostname    string     `json:"hostname"`
	Description string     `json:"description"`
	CreatedAt   time.Time  `json:"created_at"`
	KeySource   *KeySource `json:"key_source,omitempty"`
	KeyType     string     `json:"key_type,omitempty"` // "" or "rsa" | "p256" | "p384" | "p521" | "x25519"
	PQ          *PQInfo    `json:"pq,omitempty"`
	// Signing is the machine's signing block, present only in signed vaults
	// (release 1.0.25.4). Absent, the machine file marshals as before.
	Signing *SigningInfo `json:"signing,omitempty"`
}

// PQInfo is the post-quantum (ML-KEM) public half of a hybrid machine key.
type PQInfo struct {
	Alg         string `json:"alg"`
	PublicKey   string `json:"public_key"` // base64
	Fingerprint string `json:"fingerprint"`
	Sealer      string `json:"sealer"`
	// SealedSeed is the machine's SEALED ML-KEM seed published in the vault
	// (rc2 item 20G): never the seed itself. Optional; older builds and
	// upstream nvolt ignore it.
	SealedSeed *SealedSeed `json:"sealed_seed,omitempty"`
	// Replaces lists the fingerprints of this machine's earlier pq keys that
	// this key replaced (newest first; rc2 item 24 review 5). A vault that
	// still lists one of them, or a wrap made for one, is behind and may be
	// overwritten (--republish-pq, grant); any other key is not.
	// Optional; older builds ignore it.
	Replaces []string `json:"replaces,omitempty"`
}

// ReplacesKey reports whether fp is one of the keys p replaced.
func (p *PQInfo) ReplacesKey(fp string) bool {
	if p == nil || fp == "" {
		return false
	}
	for _, r := range p.Replaces {
		if r == fp {
			return true
		}
	}
	return false
}

// SealedSeed is the published copy of a machine's sealed ML-KEM seed:
// {"v":1,"sealer":"fido2","blob":"<base64 of the NVPQ2 bound blob>"}. The
// blob is bound (AEAD AAD) to the machine ID and the pq public key
// fingerprint (pkg/core/seal SealSeedBound).
type SealedSeed struct {
	V      int    `json:"v"`
	Sealer string `json:"sealer"`
	Blob   string `json:"blob"`
}

// KeySourceSecureEnclave is key_source.source for a machine whose classical
// key is a P-256 key in the Mac's Secure Enclave (`nvolt machine init
// --key-type p256 --secure-enclave`; key blob at ~/.nvolt/se/<id>.key).
const KeySourceSecureEnclave = "secure-enclave"

// KeySource describes where a machine's private key material lives: either
// a local software (PEM) key, or a PKCS#11-backed hardware token (e.g. a
// YubiKey). Absent/nil is treated as software for backward compatibility.
type KeySource struct {
	Source   string `json:"source,omitempty"` // "software" | "pkcs11" | KeySourceSecureEnclave
	Module   string `json:"module,omitempty"`
	URI      string `json:"uri,omitempty"`
	PinMode  string `json:"pin_mode,omitempty"`  // "prompt" | "env" | "none"
	OAEPMode string `json:"oaep_mode,omitempty"` // "native" | "raw"
	// PQSealer names the sealer protecting this machine's ML-KEM seed
	// (~/.nvolt/pq/<id>.sealed): "software" | "keychain" | "tpm" | "fido2".
	// Empty means the machine has no PQ key (not upgraded).
	PQSealer string `json:"pq_sealer,omitempty"`
	// Path is set for a software machine whose classical key is an existing
	// private key file referenced in place (an SSH key: `pqvolt machine init
	// --privkey ~/.ssh/id_ed25519`, `rebind --software --privkey`). The file
	// is read on every use and never copied, moved or rewritten. Absolute.
	// Only in ~/.nvolt/machines/machine-info.json: vault records drop it.
	// Older builds ignore the field; ~/.nvolt/private_key.pem is then a
	// directory (vault.KeyRefReadme inside), so they stop with a read error
	// instead of using or creating another key.
	Path string `json:"path,omitempty"`
	// FIDO2PIN is a local preference of a PKCS#11 (YubiKey PIV) machine
	// whose pq seed uses the fido2 sealer (rc2 UX3-a): FIDO2PINSameAsPKCS11
	// lets one command pass the PIV PIN it just verified to the FIDO2 key
	// once (one try) instead of asking; FIDO2PINAsk (or empty, or any other
	// value) asks for the FIDO2 PIN as usual. Never the PIN itself. macOS and
	// Linux only (Windows asks in its own dialog). Only in
	// ~/.nvolt/machines/machine-info.json: vault records drop it.
	FIDO2PIN string `json:"fido2_pin,omitempty"`
}

// key_source.fido2_pin values (KeySource.FIDO2PIN).
const (
	FIDO2PINSameAsPKCS11 = "same-as-pkcs11"
	FIDO2PINAsk          = "ask"
)

// KeyInfo represents metadata about the project master key
type KeyInfo struct {
	Version         int       `json:"version"`
	KeyID           string    `json:"key_id"`
	CreatedAt       time.Time `json:"created_at"`
	LastRotated     time.Time `json:"last_rotated,omitempty"`
	RotationHistory []string  `json:"rotation_history,omitempty"`
}

// VaultConfig represents the vault configuration
type VaultConfig struct {
	Mode       string `json:"mode"`       // "local" or "global"
	Repository string `json:"repository"` // GitHub repo (org/repo) for global mode
	Project    string `json:"project"`    // Project name
}
