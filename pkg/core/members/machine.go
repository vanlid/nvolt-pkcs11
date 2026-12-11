// Package members holds the signed-vault (release 1.0.25.4) membership model:
// the machine file's signing block and self-signature, the membership
// records in members/ (genesis, vouch, removal, re-admission) and the
// deterministic membership resolution every client runs. Pure Go; the only
// I/O is Resolve reading the members/ directory.
package members

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/machineid"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/signedfile"
	"github.com/iluxav/nvolt/pkg/types"
)

// SigningInfoV is the version of the machine file's signing block.
const SigningInfoV = 1

// SeedScheme is the scheme of a wrapped signing seed (the hybrid-v1 combiner).
const SeedScheme = "hybrid-v1"

// AlgMLKEM is the pq algorithm of every signed-vault machine.
const AlgMLKEM = "ml-kem-768"

var b64 = base64.StdEncoding

// PublicFrom converts a JSON signing public key into a sign.PublicKey,
// checking both lengths.
func PublicFrom(p types.SigningPublic) (sign.PublicKey, error) {
	ed, err1 := b64.DecodeString(p.Ed25519)
	ml, err2 := b64.DecodeString(p.MLDSA65)
	pub := sign.PublicKey{Ed25519: ed, MLDSA65: ml}
	// Fingerprint is "" exactly when a length is wrong.
	if err1 != nil || err2 != nil || pub.Fingerprint() == "" {
		return sign.PublicKey{}, errors.New("members: malformed signing public key")
	}
	return pub, nil
}

// PublicOf converts a sign.PublicKey into its JSON form.
func PublicOf(p sign.PublicKey) types.SigningPublic {
	return types.SigningPublic{Ed25519: b64.EncodeToString(p.Ed25519), MLDSA65: b64.EncodeToString(p.MLDSA65)}
}

// KeyType is the machine's classical key type ("" means rsa).
func KeyType(m *types.MachineInfo) string {
	if m.KeyType == "" {
		return "rsa"
	}
	return m.KeyType
}

// ClassicalDER returns the PKIX DER of the machine's classical public key.
func ClassicalDER(m *types.MachineInfo) ([]byte, error) {
	block, _ := pem.Decode([]byte(m.PublicKey))
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf("members: machine %s: public_key is not a PUBLIC KEY PEM", m.ID)
	}
	return block.Bytes, nil
}

// PQPublic returns the machine's ML-KEM encapsulation key.
func PQPublic(m *types.MachineInfo) ([]byte, error) {
	if m.PQ == nil {
		return nil, fmt.Errorf("members: machine %s has no pq key (run 'pqvolt machine upgrade')", m.ID)
	}
	if m.PQ.Alg != AlgMLKEM {
		return nil, fmt.Errorf("members: machine %s: unsupported pq.alg %q", m.ID, m.PQ.Alg)
	}
	ek, err := b64.DecodeString(m.PQ.PublicKey)
	if err != nil || len(ek) == 0 {
		return nil, fmt.Errorf("members: machine %s: bad pq public key", m.ID)
	}
	return ek, nil
}

// KeyFingerprints computes the classical and pq fingerprints from the
// machine's actual public keys (not from its fingerprint fields).
func KeyFingerprints(m *types.MachineInfo) (classical, pq string, err error) {
	der, err := ClassicalDER(m)
	if err != nil {
		return "", "", err
	}
	ek, err := PQPublic(m)
	if err != nil {
		return "", "", err
	}
	return hybrid.Fingerprint(der), hybrid.Fingerprint(ek), nil
}

func recipient(m *types.MachineInfo) (hybrid.Recipient, error) {
	der, err := ClassicalDER(m)
	if err != nil {
		return hybrid.Recipient{}, err
	}
	ek, err := PQPublic(m)
	if err != nil {
		return hybrid.Recipient{}, err
	}
	return hybrid.Recipient{KeyType: KeyType(m), ClassicalPub: der, PQPub: ek}, nil
}

// NewSigningInfo builds the signing block for m from a 32-byte signing seed:
// the derived public keys and the seed wrapped to m's own classical and pq
// keys (hybrid.WrapSigningSeed). m needs a pq block.
func NewSigningInfo(m *types.MachineInfo, seed []byte) (*types.SigningInfo, error) {
	if m == nil || m.ID == "" {
		return nil, errors.New("members: machine without id")
	}
	k, err := sign.NewKeyFromSeed(seed)
	if err != nil {
		return nil, err
	}
	pub := k.Public()
	k.Wipe()
	return wrapSeedInfo(m, pub, seed)
}

func wrapSeedInfo(m *types.MachineInfo, pub sign.PublicKey, seed []byte) (*types.SigningInfo, error) {
	r, err := recipient(m)
	if err != nil {
		return nil, err
	}
	s, err := hybrid.WrapSigningSeed(r, m.ID, seed)
	if err != nil {
		return nil, err
	}
	return &types.SigningInfo{
		V:           SigningInfoV,
		Public:      PublicOf(pub),
		Fingerprint: pub.Fingerprint(),
		WrappedSeed: &types.WrappedSigningSeed{
			Scheme:    SeedScheme,
			Classical: types.SealedCT{Alg: s.ClassicalAlg, PublicKeyFingerprint: hybrid.Fingerprint(r.ClassicalPub), CT: b64.EncodeToString(s.ClassicalCT)},
			PQ:        types.SealedCT{Alg: s.PQAlg, PublicKeyFingerprint: hybrid.Fingerprint(r.PQPub), CT: b64.EncodeToString(s.PQCT)},
			Nonce:     b64.EncodeToString(s.Nonce),
			Wrapped:   b64.EncodeToString(s.Ciphertext),
		},
	}, nil
}

// RewrapSigningSeed is the signing block after a machine upgrade with its
// keys still available (spec 4): the same signing key k (from seed), the seed
// wrapped to m's new classical and pq keys. The machine file signed with k
// afterwards is the change "signed by the previous key"; pq.replaces keeps
// working as before.
func RewrapSigningSeed(m *types.MachineInfo, k *sign.PrivateKey, seed []byte) (*types.SigningInfo, error) {
	if m == nil || m.ID == "" || k == nil {
		return nil, errors.New("members: machine without id or signing key")
	}
	d, err := sign.NewKeyFromSeed(seed)
	if err != nil {
		return nil, err
	}
	same := d.Public().Equal(k.Public())
	d.Wipe()
	if !same {
		return nil, errors.New("members: signing seed does not match the signing key")
	}
	return wrapSeedInfo(m, k.Public(), seed)
}

// UnwrapSeed opens m's wrapped signing seed with the machine's own keys and
// checks that it derives the published signing key. The caller clears the
// returned seed.
func UnwrapSeed(m *types.MachineInfo, ck hybrid.ClassicalKey, pq hybrid.PQKey) ([]byte, error) {
	if m == nil || m.Signing == nil || m.Signing.WrappedSeed == nil {
		return nil, errors.New("members: machine has no wrapped signing seed")
	}
	w := m.Signing.WrappedSeed
	if w.Scheme != SeedScheme {
		return nil, fmt.Errorf("members: unsupported signing seed scheme %q", w.Scheme)
	}
	dec := func(s string) []byte { b, _ := b64.DecodeString(s); return b }
	s := &hybrid.Sealed{
		ClassicalAlg: w.Classical.Alg, ClassicalCT: dec(w.Classical.CT),
		PQAlg: w.PQ.Alg, PQCT: dec(w.PQ.CT),
		Nonce: dec(w.Nonce), Ciphertext: dec(w.Wrapped),
	}
	seed, err := hybrid.UnwrapSigningSeed(s, m.ID, ck, pq)
	if err != nil {
		return nil, err
	}
	k, err := sign.NewKeyFromSeed(seed)
	if err != nil {
		clear(seed)
		return nil, err
	}
	defer k.Wipe()
	want, err := PublicFrom(m.Signing.Public)
	if err != nil || !k.Public().Equal(want) {
		clear(seed)
		return nil, ErrSeedMismatch
	}
	return seed, nil
}

// ErrSeedMismatch: a signing seed opened, but its key is not the published
// signing key.
var ErrSeedMismatch = errors.New("members: signing seed does not match the published signing key")

// OpenSigningSeed unwraps m's signing seed and returns the signing key. It
// fails unless the derived public key equals m.Signing.Public.
func OpenSigningSeed(m *types.MachineInfo, ck hybrid.ClassicalKey, pq hybrid.PQKey) (*sign.PrivateKey, error) {
	seed, err := UnwrapSeed(m, ck, pq)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	return sign.NewKeyFromSeed(seed)
}

// MachinePath is the logical path of a machine file.
func MachinePath(id string) string { return "machines/" + id + ".json" }

// SignMachineFile self-signs a machine file (role member, signer id, path
// machines/<id>.json).
func SignMachineFile(data []byte, id string, k *sign.PrivateKey, vaultID string) ([]byte, error) {
	return signedfile.Sign(data, signedfile.RoleMember, vaultID, MachinePath(id), id, k)
}

// MarshalMachine writes m as signed-vault machine file content (unsigned).
func MarshalMachine(m *types.MachineInfo) ([]byte, error) {
	return json.Marshal(m)
}

// sigSigner returns the signer named in a file's "sig" member ("" if absent
// or unreadable).
func sigSigner(data []byte) string {
	var head struct {
		Sig *struct {
			Signer string `json:"signer"`
		} `json:"sig"`
	}
	if json.Unmarshal(data, &head) != nil || head.Sig == nil {
		return ""
	}
	return head.Sig.Signer
}

// SigSigner is the signer named in a file's "sig" member ("" if none).
func SigSigner(data []byte) string { return sigSigner(data) }

// VerifyMachineFile checks a signed-vault machine file: it parses, carries a
// signing block whose fingerprint matches its keys, is signed (role member)
// by itself under machines/<id>.json, its fingerprint fields match its
// actual public keys, and its wrapped seed was made for those keys.
func VerifyMachineFile(data []byte, id, vaultID string) (*types.MachineInfo, sign.PublicKey, error) {
	path := MachinePath(id)
	fail := func(format string, args ...any) (*types.MachineInfo, sign.PublicKey, error) {
		return nil, sign.PublicKey{}, Unverified("signed vault: "+path+": "+format, args...)
	}
	if _, err := signedfile.Content(data); err != nil {
		return fail("%v", err)
	}
	var m types.MachineInfo
	if err := json.Unmarshal(data, &m); err != nil {
		return fail("not a machine file")
	}
	if err := machineid.Validate(m.ID); err != nil || m.ID != id {
		return fail("machine id %q does not match the file name", m.ID)
	}
	signer := sigSigner(data)
	if signer == "" {
		return fail("not signed")
	}
	if signer != id {
		return fail("%s may not sign this file", signer)
	}
	if m.Signing == nil {
		return fail("no signing block")
	}
	if m.Signing.V != SigningInfoV {
		return fail("unsupported signing block version %d", m.Signing.V)
	}
	pub, err := PublicFrom(m.Signing.Public)
	if err != nil {
		return fail("%v", err)
	}
	if m.Signing.Fingerprint != pub.Fingerprint() {
		return fail("signing fingerprint does not match the signing key")
	}
	if _, err := signedfile.Verify(data, signedfile.RoleMember, vaultID, path, pub); err != nil {
		return nil, sign.PublicKey{}, SigError(path, err)
	}
	cfp, pqfp, err := KeyFingerprints(&m)
	if err != nil {
		return fail("%v", err)
	}
	if m.Fingerprint != cfp || m.PQ.Fingerprint != pqfp {
		return fail("fingerprint fields do not match the public keys")
	}
	if w := m.Signing.WrappedSeed; w == nil || w.Classical.PublicKeyFingerprint != m.Fingerprint || w.PQ.PublicKeyFingerprint != m.PQ.Fingerprint {
		return nil, sign.PublicKey{}, Unverified("members: %s: wrapped signing seed is for other keys", path)
	}
	return &m, pub, nil
}

// SigError maps a signedfile verification error to the signed-vault text:
// "not signed" or "signature does not verify (<alg>)".
func SigError(path string, err error) error {
	msg := err.Error()
	switch {
	case bytes.Contains([]byte(msg), []byte("not signed")):
		return Unverified("signed vault: %s: not signed", path)
	case errors.Is(err, sign.ErrBadSignature):
		alg := "malformed"
		switch {
		case bytes.Contains([]byte(msg), []byte("ed25519")):
			alg = "ed25519"
		case bytes.Contains([]byte(msg), []byte("ml-dsa-65")):
			alg = "ml-dsa-65"
		}
		return Unverified("signed vault: %s: signature does not verify (%s)", path, alg)
	}
	return Unverified("signed vault: %s: %v", path, err)
}
