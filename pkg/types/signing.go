package types

// SigningPublic is a machine's (or the vault root's) hybrid signing public
// key: an Ed25519 key (32 bytes) and an ML-DSA-65 key (1952 bytes), both
// standard base64. It has the JSON shape of sign.PublicKey (pkg/core/sign).
type SigningPublic struct {
	Ed25519 string `json:"ed25519"`
	MLDSA65 string `json:"mldsa65"`
}

// SealedCT is one lock of a wrapped signing seed: the algorithm, the
// fingerprint of the public key it was made for and the ciphertext (base64).
type SealedCT struct {
	Alg                  string `json:"alg"`
	PublicKeyFingerprint string `json:"public_key_fingerprint"`
	CT                   string `json:"ct"`
}

// WrappedSigningSeed is a machine's signing seed wrapped to its own hybrid
// key (pkg/core/hybrid WrapSigningSeed, scheme "hybrid-v1"). Only that
// machine can open it.
type WrappedSigningSeed struct {
	Scheme    string   `json:"scheme"`
	Classical SealedCT `json:"classical"`
	PQ        SealedCT `json:"pq"`
	Nonce     string   `json:"nonce"`
	Wrapped   string   `json:"wrapped"`
}

// SigningInfo is the "signing" block of a machine file in a signed vault
// (release 1.0.25.3): the machine's signing public keys, their fingerprint
// and the self-wrapped signing seed. Unsigned vaults never carry it.
type SigningInfo struct {
	V           int                 `json:"v"`
	Public      SigningPublic       `json:"public"`
	Fingerprint string              `json:"fingerprint"`
	WrappedSeed *WrappedSigningSeed `json:"wrapped_seed,omitempty"`
}
