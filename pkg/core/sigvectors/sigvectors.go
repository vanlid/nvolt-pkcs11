// Package sigvectors checks the signed-vault test vectors
// (testdata/vectors/signed, schema "pqvolt-signed-vector/1"): hybrid signing
// keys and signatures, the environment key and master-key ID, the vault ID,
// canonical JSON, signed files, the self-wrapped signing seed and a small
// signed vault (plan S2; its check writes the files to a temporary
// directory). The Go tests run it on the committed files and the apps run it
// through pkg/mobile, so every platform checks the same bytes.
//
// TEST ONLY: every private key, seed and master key in the vectors is public.
// The formats they pin are frozen at the 1.0.25.3 release.
package sigvectors

import (
	"bytes"
	"crypto/ecdh"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/iluxav/nvolt/pkg/core/canon"
	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/signedfile"
)

// Schema is the schema of every signed-vault vector.
const Schema = "pqvolt-signed-vector/1"

// TestOnlyNote starts every vector's description.
const TestOnlyNote = "TEST ONLY — private keys are public."

// Vector kinds.
const (
	KindSign            = "sign"
	KindEnvKey          = "env-key"
	KindVaultID         = "vault-id"
	KindCanon           = "canon"
	KindSignedFile      = "signed-file"
	KindSigningSeedWrap = "signing-seed-wrap"
)

// Header is common to every vector.
type Header struct {
	Schema      string `json:"schema"`
	TestOnly    bool   `json:"test_only"`
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	Description string `json:"description"`
}

// SigJSON is a hybrid signature, both halves base64.
type SigJSON struct {
	Ed25519 []byte `json:"ed25519"`
	MLDSA65 []byte `json:"mldsa65"`
}

// SignVector (kind "sign"): key derivation from a seed and a deterministic
// signature.
type SignVector struct {
	Header
	SeedB64          []byte  `json:"seed_b64"`
	Ed25519PublicB64 []byte  `json:"ed25519_public_b64"`
	MLDSA65PublicB64 []byte  `json:"mldsa65_public_b64"`
	Fingerprint      string  `json:"fingerprint"`
	MessageB64       []byte  `json:"message_b64"`
	Signature        SigJSON `json:"signature"`
}

// EnvKeyVector (kind "env-key"): environment signing seed, key and master-key
// ID of a master key.
type EnvKeyVector struct {
	Header
	MasterKeyB64 []byte         `json:"master_key_b64"`
	EnvSeedB64   []byte         `json:"env_seed_b64"`
	Public       sign.PublicKey `json:"public"`
	MasterKeyID  string         `json:"master_key_id"`
	SecretKeyB64 []byte         `json:"secret_key_b64"`
}

// VaultIDVector (kind "vault-id"): vault ID and short form of a root key.
type VaultIDVector struct {
	Header
	Root    sign.PublicKey `json:"root"`
	VaultID string         `json:"vault_id"`
	Short   string         `json:"short"`
}

// CanonCase is one accepted canonical-JSON input and its canonical form.
type CanonCase struct {
	In  string `json:"in"`
	Out string `json:"out"`
}

// CanonVector (kind "canon"): inputs Canonical accepts (with their output)
// and rejects. RejectB64 holds rejected inputs that are not valid UTF-8 and
// so cannot be JSON strings.
type CanonVector struct {
	Header
	Accept    []CanonCase `json:"accept"`
	Reject    []string    `json:"reject"`
	RejectB64 [][]byte    `json:"reject_b64"`
}

// SignedFileNegative is a variation of a signed-file vector that must fail;
// empty fields keep the vector's value.
type SignedFileNegative struct {
	Why     string          `json:"why"`
	VaultID string          `json:"vault_id,omitempty"`
	Path    string          `json:"path,omitempty"`
	Role    string          `json:"role,omitempty"`
	File    json.RawMessage `json:"file,omitempty"`
}

// SignedFileVector (kind "signed-file"): a signed file that must verify to
// signer, its record and file hashes, and negatives that must fail.
type SignedFileVector struct {
	Header
	VaultID   string               `json:"vault_id"`
	Path      string               `json:"path"`
	Role      string               `json:"role"`
	Public    sign.PublicKey       `json:"public"`
	File      json.RawMessage      `json:"file"`
	Signer    string               `json:"signer"`
	Hash      string               `json:"hash"`
	FileHash  string               `json:"file_hash"`
	Negatives []SignedFileNegative `json:"negatives"`
}

// Classical is a machine's classical key, as in nvolt-vector/1.
type Classical struct {
	KeyType          string `json:"key_type"`
	PrivateKeyFormat string `json:"private_key_format"`
	PrivateKey       string `json:"private_key"`
	PublicKeySPKI    []byte `json:"public_key_spki_b64"`
}

// PQ is a machine's ML-KEM-768 key.
type PQ struct {
	SeedB64          []byte `json:"seed_b64"`
	EncapsulationKey []byte `json:"encapsulation_key_b64"`
}

// AlgCT is one half of a wrap.
type AlgCT struct {
	Alg                  string `json:"alg"`
	PublicKeyFingerprint string `json:"public_key_fingerprint"`
	CT                   []byte `json:"ct"`
}

// WrappedSeed is a self-wrapped signing seed (hybrid.WrapSigningSeed).
type WrappedSeed struct {
	Scheme      string `json:"scheme"`
	Classical   AlgCT  `json:"classical"`
	PQ          AlgCT  `json:"pq"`
	Nonce       []byte `json:"nonce"`
	WrappedSeed []byte `json:"wrapped_seed"`
}

// SigningSeedWrapVector (kind "signing-seed-wrap"): a signing seed wrapped to
// a machine (decrypt-only: the wrap is randomized).
type SigningSeedWrapVector struct {
	Header
	Classical       Classical      `json:"classical"`
	PQ              PQ             `json:"pq"`
	MachineID       string         `json:"machine_id"`
	Wrapped         WrappedSeed    `json:"wrapped"`
	ExpectedSeedB64 []byte         `json:"expected_seed_b64"`
	ExpectedPublic  sign.PublicKey `json:"expected_public"`
}

// SchemeHybridV1 is the wrap scheme of a self-wrapped signing seed: the
// hybrid-v1 combiner with info prefix "pqvolt/wrap/signing-seed/v1".
const SchemeHybridV1 = "hybrid-v1"

// Check checks one vector file. It fails on an unsupported schema or kind, a
// vector not marked test-only, an unknown field, or any mismatch.
func Check(raw []byte) error {
	var h Header
	if err := json.Unmarshal(raw, &h); err != nil {
		return fmt.Errorf("sigvectors: %w", err)
	}
	var v any
	var check func() error
	switch h.Kind {
	case KindSign:
		x := &SignVector{}
		v, check = x, func() error { return checkSign(x) }
	case KindEnvKey:
		x := &EnvKeyVector{}
		v, check = x, func() error { return checkEnvKey(x) }
	case KindVaultID:
		x := &VaultIDVector{}
		v, check = x, func() error { return checkVaultID(x) }
	case KindCanon:
		x := &CanonVector{}
		v, check = x, func() error { return checkCanon(x) }
	case KindSignedFile:
		x := &SignedFileVector{}
		v, check = x, func() error { return checkSignedFile(x) }
	case KindSigningSeedWrap:
		x := &SigningSeedWrapVector{}
		v, check = x, func() error { return checkSeedWrap(x) }
	case KindSignedVault:
		x := &SignedVaultVector{}
		v, check = x, func() error { return checkSignedVault(x) }
	}
	if h.Schema != Schema || check == nil {
		return fmt.Errorf("sigvectors: %s: unsupported", h.Name)
	}
	if !h.TestOnly || !strings.HasPrefix(h.Description, TestOnlyNote) {
		return fmt.Errorf("sigvectors: %s: not marked test-only", h.Name)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("sigvectors: %s: %w", h.Name, err)
	}
	if err := check(); err != nil {
		return fmt.Errorf("sigvectors: %s: %w", h.Name, err)
	}
	return nil
}

// CheckDir checks every *.json file in dir (sorted) and returns how many it
// checked.
func CheckDir(dir string) (int, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return 0, err
	}
	if len(files) == 0 {
		return 0, fmt.Errorf("sigvectors: no vectors in %s", dir)
	}
	sort.Strings(files)
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			return 0, err
		}
		if err := Check(raw); err != nil {
			return 0, fmt.Errorf("%s: %w", filepath.Base(f), err)
		}
	}
	return len(files), nil
}

func mismatch(field string) error { return fmt.Errorf("%s does not match", field) }

func checkSign(v *SignVector) error {
	k, err := sign.NewKeyFromSeed(v.SeedB64)
	if err != nil {
		return err
	}
	defer k.Wipe()
	pub := k.Public()
	switch {
	case !bytes.Equal(pub.Ed25519, v.Ed25519PublicB64):
		return mismatch("ed25519_public_b64")
	case !bytes.Equal(pub.MLDSA65, v.MLDSA65PublicB64):
		return mismatch("mldsa65_public_b64")
	case pub.Fingerprint() != v.Fingerprint:
		return mismatch("fingerprint")
	}
	sig := sign.Signature{Ed25519: v.Signature.Ed25519, MLDSA65: v.Signature.MLDSA65}
	if err := sign.Verify(pub, v.MessageB64, sig); err != nil {
		return err
	}
	got, err := k.Sign(v.MessageB64)
	if err != nil {
		return err
	}
	if !bytes.Equal(got.Ed25519, sig.Ed25519) || !bytes.Equal(got.MLDSA65, sig.MLDSA65) {
		return mismatch("signature (deterministic signing)")
	}
	return nil
}

func checkEnvKey(v *EnvKeyVector) error {
	seed, err := sign.EnvSeedFromMaster(v.MasterKeyB64)
	if err != nil {
		return err
	}
	defer clear(seed)
	if !bytes.Equal(seed, v.EnvSeedB64) {
		return mismatch("env_seed_b64")
	}
	k, err := sign.EnvKeyFromMaster(v.MasterKeyB64)
	if err != nil {
		return err
	}
	defer k.Wipe()
	if !k.Public().Equal(v.Public) {
		return mismatch("public")
	}
	id, err := sign.MasterKeyID(v.MasterKeyB64)
	if err != nil {
		return err
	}
	if id != v.MasterKeyID {
		return mismatch("master_key_id")
	}
	sk, err := sign.SecretKeyFromMaster(v.MasterKeyB64)
	if err != nil {
		return err
	}
	defer clear(sk)
	if !bytes.Equal(sk, v.SecretKeyB64) {
		return mismatch("secret_key_b64")
	}
	return nil
}

func checkVaultID(v *VaultIDVector) error {
	id := sign.VaultID(v.Root)
	if id != v.VaultID {
		return mismatch("vault_id")
	}
	if err := sign.CheckVaultID(id); err != nil {
		return err
	}
	if sign.ShortVaultID(id) != v.Short {
		return mismatch("short")
	}
	return nil
}

func checkCanon(v *CanonVector) error {
	if len(v.Accept) == 0 || len(v.Reject) == 0 {
		return errors.New("empty accept or reject list")
	}
	for i, c := range v.Accept {
		got, err := canon.Canonical([]byte(c.In))
		if err != nil {
			return fmt.Errorf("accept[%d]: %w", i, err)
		}
		if string(got) != c.Out {
			return mismatch(fmt.Sprintf("accept[%d].out", i))
		}
		again, err := canon.Canonical(got)
		if err != nil || !bytes.Equal(again, got) {
			return fmt.Errorf("accept[%d]: canonical form is not stable", i)
		}
	}
	rejects := v.RejectB64
	for _, r := range v.Reject {
		rejects = append(rejects, []byte(r))
	}
	for i, r := range rejects {
		if _, err := canon.Canonical(r); err == nil {
			return fmt.Errorf("reject %d (%q) accepted", i, r)
		}
	}
	return nil
}

func checkSignedFile(v *SignedFileVector) error {
	signer, err := signedfile.Verify(v.File, v.Role, v.VaultID, v.Path, v.Public)
	if err != nil {
		return err
	}
	if signer != v.Signer {
		return mismatch("signer")
	}
	if h, err := signedfile.Hash(v.File); err != nil || h != v.Hash {
		return mismatch("hash")
	}
	if h, err := signedfile.FileHash(v.File); err != nil || h != v.FileHash {
		return mismatch("file_hash")
	}
	if len(v.Negatives) == 0 {
		return errors.New("no negatives")
	}
	for _, n := range v.Negatives {
		vid, path, role, file := v.VaultID, v.Path, v.Role, v.File
		if n.VaultID != "" {
			vid = n.VaultID
		}
		if n.Path != "" {
			path = n.Path
		}
		if n.Role != "" {
			role = n.Role
		}
		if n.File != nil {
			file = n.File
		}
		if _, err := signedfile.Verify(file, role, vid, path, v.Public); err == nil {
			return fmt.Errorf("negative %q verifies", n.Why)
		}
	}
	return nil
}

// classicalKey loads a vector's classical private key and checks that it
// matches public_key_spki_b64.
func classicalKey(c Classical) (hybrid.ClassicalKey, error) {
	var ck hybrid.ClassicalKey
	var pub any
	switch {
	case c.KeyType == "rsa" && c.PrivateKeyFormat == "pem-pkcs1":
		blk, _ := pem.Decode([]byte(c.PrivateKey))
		if blk == nil {
			return nil, errors.New("classical: bad PEM")
		}
		k, err := x509.ParsePKCS1PrivateKey(blk.Bytes)
		if err != nil {
			return nil, err
		}
		ck, pub = hybrid.NewSoftwareRSAKey(k), &k.PublicKey
	case c.PrivateKeyFormat == c.KeyType+"-scalar-b64":
		curves := map[string]ecdh.Curve{"p256": ecdh.P256(), "p384": ecdh.P384(), "p521": ecdh.P521(), "x25519": ecdh.X25519()}
		curve, ok := curves[c.KeyType]
		if !ok {
			return nil, fmt.Errorf("classical: unsupported key type %q", c.KeyType)
		}
		raw, err := base64.StdEncoding.DecodeString(c.PrivateKey)
		if err != nil {
			return nil, err
		}
		k, err := curve.NewPrivateKey(raw)
		if err != nil {
			return nil, err
		}
		if ck, err = hybrid.NewSoftwareECKey(c.KeyType, raw); err != nil {
			return nil, err
		}
		pub = k.PublicKey()
	default:
		return nil, fmt.Errorf("classical: unsupported key %q / %q", c.KeyType, c.PrivateKeyFormat)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(der, c.PublicKeySPKI) {
		return nil, mismatch("classical.public_key_spki_b64")
	}
	return ck, nil
}

func checkSeedWrap(v *SigningSeedWrapVector) error {
	ck, err := classicalKey(v.Classical)
	if err != nil {
		return err
	}
	pq, ek, err := hybrid.NewMLKEMKeyFromSeed(v.PQ.SeedB64)
	if err != nil {
		return err
	}
	switch {
	case !bytes.Equal(ek, v.PQ.EncapsulationKey):
		return mismatch("pq.encapsulation_key_b64")
	case v.Wrapped.Scheme != SchemeHybridV1:
		return fmt.Errorf("unknown scheme %q", v.Wrapped.Scheme)
	case v.Wrapped.Classical.PublicKeyFingerprint != hybrid.Fingerprint(v.Classical.PublicKeySPKI):
		return mismatch("wrapped.classical.public_key_fingerprint")
	case v.Wrapped.PQ.PublicKeyFingerprint != hybrid.Fingerprint(ek):
		return mismatch("wrapped.pq.public_key_fingerprint")
	}
	s := &hybrid.Sealed{
		ClassicalAlg: v.Wrapped.Classical.Alg, ClassicalCT: v.Wrapped.Classical.CT,
		PQAlg: v.Wrapped.PQ.Alg, PQCT: v.Wrapped.PQ.CT,
		Nonce: v.Wrapped.Nonce, Ciphertext: v.Wrapped.WrappedSeed,
	}
	seed, err := hybrid.UnwrapSigningSeed(s, v.MachineID, ck, pq)
	if err != nil {
		return err
	}
	defer clear(seed)
	if !bytes.Equal(seed, v.ExpectedSeedB64) {
		return mismatch("expected_seed_b64")
	}
	k, err := sign.NewKeyFromSeed(seed)
	if err != nil {
		return err
	}
	defer k.Wipe()
	if !k.Public().Equal(v.ExpectedPublic) {
		return mismatch("expected_public")
	}
	// Negatives: another machine ID, and opening it as a master-key wrap.
	if x, err := hybrid.UnwrapSigningSeed(s, v.MachineID+"-other", ck, pq); err == nil {
		clear(x)
		return errors.New("negative: opens for another machine ID")
	}
	if x, err := hybrid.Unwrap(s, hybrid.Context{MachineID: v.MachineID}, ck, pq); err == nil {
		clear(x)
		return errors.New("negative: opens as a master-key wrap")
	}
	return nil
}
