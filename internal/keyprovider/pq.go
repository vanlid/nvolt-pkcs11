package keyprovider

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/types"
)

// Sealer names stored in key_source.pq_sealer (and pq.sealer in the vault).
const (
	SealerSoftware = "software"
	SealerKeychain = "keychain"
	SealerTPM      = "tpm"
	SealerFIDO2    = "fido2"
)

// ErrKeychainLocked is returned when the macOS login keychain is locked
// (errSecInteractionNotAllowed, -25308; typically an ssh session). The CLI
// prints exactly this text.
var ErrKeychainLocked = errors.New("login keychain is locked (ssh session?) — run: security unlock-keychain ~/Library/Keychains/login.keychain-db")

// SealedPath returns where this machine's sealed ML-KEM seed lives:
// <nvolt root>/pq/<machineID>.sealed. The nvolt root is ~/.nvolt (or
// $NVOLT_CONFIG), so by default this equals seal.SealedPath(home, machineID).
func SealedPath(machineID string) (string, error) {
	hp, err := vault.GetHomePaths()
	if err != nil {
		return "", err
	}
	return filepath.Join(hp.Root, "pq", machineID+".sealed"), nil
}

// SealerFor builds the sealer named by src.PQSealer for this machine.
//
// A sealer may hold a hardware session (tpm: the token's shared PKCS#11
// session); release it with CloseSealer when done.
func SealerFor(machineID string, src *types.KeySource) (seal.Sealer, error) {
	if src == nil || src.PQSealer == "" {
		return nil, errors.New("no pq sealer configured for this machine (run `pqvolt machine upgrade`)")
	}
	switch src.PQSealer {
	case SealerSoftware:
		newSealer := newSoftwareSealer
		if src.Path != "" {
			// A key-file (SSH key) machine; also after rebind --pkcs11,
			// which keeps the path while pq_sealer is software.
			newSealer = func() (seal.Sealer, error) { return newKeyFileSealer(src.Path) }
		}
		s, err := newSealer()
		if err != nil && src.Source == sourcePKCS11 {
			return nil, pkcs11Fallback(err.Error())
		}
		return s, err
	case SealerKeychain:
		return keychainSealerFor(machineID)
	case SealerTPM:
		// The TPM is reached through the machine's PKCS#11 token (the
		// wolfPKCS11 TPM module): AES-GCM under a non-extractable key on it.
		if src.Source != sourcePKCS11 {
			return nil, errors.New("the tpm sealer needs a machine whose key is on a PKCS#11 TPM token " +
				"(pqvolt init/rebind --pkcs11 with the built-in TPM module); " + suggestSoftware)
		}
		s, err := newTPMSealer(src, machineID)
		return s, withKeySourceFallback(err, src)
	case SealerFIDO2:
		// Always a fresh credential when sealing: after a YubiKey FIDO reset
		// (the usual reason for `machine upgrade --force`) the old one is
		// gone. Unseal takes the credential ID from the sealed payload.
		s, err := newFIDO2SealerFn(machineID)
		return s, withKeySourceFallback(err, src)
	default:
		return nil, fmt.Errorf("unknown pq sealer %q", src.PQSealer)
	}
}

// Sealer constructors, variables so tests can check which one SealerFor
// picks without a token or security key. NewPKCS11Sealer/NewFIDO2Sealer
// exist in every build; in a build without PKCS#11 (or off Windows for
// fido2) they return an error suggesting the software sealer.
var (
	newTPMSealer     = NewPKCS11Sealer
	newFIDO2SealerFn = NewFIDO2Sealer
)

// CloseSealer releases what a sealer from SealerFor holds (the tpm sealer's
// PKCS#11 session); a no-op for sealers that hold nothing.
func CloseSealer(s seal.Sealer) {
	if c, ok := s.(io.Closer); ok && c != nil {
		_ = c.Close()
	}
}

// AutoSealer picks the sealer for `machine upgrade --sealer auto` from the
// machine's key source: keychain for a macOS Secure Enclave key; for a
// PKCS#11 key, tpm on the wolfPKCS11/TPM module (built-in "embedded" or a
// wolf/tpm-named module) and fido2 on OpenSC (YubiKey PIV, whose FIDO2
// application does the sealing); software otherwise.
func AutoSealer(src *types.KeySource) (string, error) {
	if src == nil {
		return SealerSoftware, nil
	}
	if src.Source == types.KeySourceSecureEnclave {
		return SealerKeychain, nil
	}
	if src.Source != sourcePKCS11 {
		return SealerSoftware, nil
	}
	mod := strings.ToLower(src.Module)
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(src.Module, `\`, "/")))
	switch {
	case mod == "embedded" || mod == "builtin" || strings.Contains(base, "wolf") || strings.Contains(base, "tpm"):
		return SealerTPM, nil
	case strings.Contains(base, "opensc"):
		return SealerFIDO2, nil
	}
	return "", fmt.Errorf("cannot pick a pq sealer for PKCS#11 module %q; pass --sealer", src.Module)
}

// newSoftwareSealer keys the software sealer with the machine's private key
// PEM exactly as stored on disk (see seal.NewSoftwareSealer).
func newSoftwareSealer() (seal.Sealer, error) {
	hp, err := vault.GetHomePaths()
	if err != nil {
		return nil, err
	}
	pemBytes, err := os.ReadFile(hp.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("software pq sealer needs the machine's private key file: %w", err)
	}
	defer clear(pemBytes)
	return seal.NewSoftwareSealer(pemBytes), nil
}

// LoadPQKey returns this machine's ML-KEM key, unsealed from
// <nvolt root>/pq/<machineID>.sealed with the sealer named in
// machine-info.json key_source.pq_sealer.
//
// A machine without key_source.pq_sealer has no PQ key: LoadPQKey returns
// nil, nil (v1 wraps need none). pq_sealer is only written by a successful
// `pqvolt machine upgrade`, so once it is set a missing or unreadable sealed
// file is an error, never a silent nil: the machine's v2 wraps would be
// unopenable and the caller must say so.
func LoadPQKey(machineID string) (hybrid.PQKey, error) {
	hp, err := vault.GetHomePaths()
	if err != nil {
		return nil, err
	}
	if !vault.FileExists(hp.MachineInfo) {
		return nil, nil
	}
	mi, err := vault.LoadMachineInfoFromFile(hp.MachineInfo)
	if err != nil {
		return nil, err
	}
	if mi.KeySource == nil || mi.KeySource.PQSealer == "" {
		return nil, nil
	}
	if mi.ID != machineID {
		return nil, fmt.Errorf("pq key: machine %q is not this machine (%q)", machineID, mi.ID)
	}
	seed, err := UnsealSeed(machineID, mi.KeySource)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	key, ek, err := hybrid.NewMLKEMKeyFromSeed(seed)
	if err != nil {
		return nil, err
	}
	if mi.PQ != nil {
		want, err := base64.StdEncoding.DecodeString(mi.PQ.PublicKey)
		if err != nil || !bytes.Equal(want, ek) {
			return nil, fmt.Errorf("pq key: sealed seed does not match machine-info.json pq.public_key")
		}
	}
	return key, nil
}

// VaultSealedSeeds, when set (by the cli), returns the sealed seeds
// published for machineID in the vaults this process can see
// (machines/<id>.json pq.sealed_seed), in preference order. UnsealSeed uses
// them when the local cache is missing or unusable.
var VaultSealedSeeds func(machineID string) []*types.SealedSeed

// VaultPQKeys, when set (by the cli), returns the pq blocks the vaults this
// process can see publish for machineID (machines/<id>.json pq). UnsealSeed
// uses it to tell whether this computer's pq key has been superseded by a
// key published from another computer with the same identity.
var VaultPQKeys func(machineID string) []*types.PQInfo

// supersededLocally reports whether local (this home's pq key) is
// superseded in the vaults: at least one visible vault lists another key for
// this machine that local did not itself replace (so not an older one), and
// none lists local. Then restoring local's sealed seed from machine-info.json
// would bring back a key no vault uses, over a newer published one (rc2
// finding 7 c).
func supersededLocally(machineID string, local *types.PQInfo) bool {
	if VaultPQKeys == nil || local == nil || local.Fingerprint == "" {
		return false
	}
	newer := false
	for _, p := range VaultPQKeys(machineID) {
		switch {
		case p == nil:
		case p.Fingerprint == local.Fingerprint:
			return false
		case !local.ReplacesKey(p.Fingerprint):
			newer = true
		}
	}
	return newer
}

// UnsealSeed returns this machine's ML-KEM seed, unsealed with the sealer
// named by src.PQSealer. Sources, in order (item 20G):
//
//  1. the local cache <nvolt root>/pq/<id>.sealed (bound "NVPQ2" or legacy
//     "NVPQ1" blob), when present and it unseals;
//  2. the published copy in machine-info.json pq.sealed_seed;
//  3. the published copies in the vaults (VaultSealedSeeds).
//
// A published copy must be a bound blob for this machine ID and its pq
// fingerprint (from machine-info.json); after it unseals, it is written back
// as the local cache. The caller clears the returned seed.
func UnsealSeed(machineID string, src *types.KeySource) ([]byte, error) {
	p, err := SealedPath(machineID)
	if err != nil {
		return nil, err
	}
	var want *seal.Binding
	var homeCopy *types.SealedSeed
	var localPQ *types.PQInfo
	if hp, err := vault.GetHomePaths(); err == nil && vault.FileExists(hp.MachineInfo) {
		if mi, err := vault.LoadMachineInfoFromFile(hp.MachineInfo); err == nil && mi.ID == machineID && mi.PQ != nil {
			want = &seal.Binding{MachineID: machineID, PQFingerprint: mi.PQ.Fingerprint}
			homeCopy = mi.PQ.SealedSeed
			localPQ = mi.PQ
		}
	}
	s, err := SealerFor(machineID, src)
	if err != nil {
		return nil, err
	}
	defer CloseSealer(s)

	var localErr error
	blob, err := os.ReadFile(p)
	if err != nil {
		localErr = fmt.Errorf("cannot read sealed seed %s: %w", p, err)
	} else {
		seed, err := seal.UnsealSeedAny(s, blob, want)
		if err == nil {
			return seed, nil
		}
		localErr = fmt.Errorf("unseal %s: %w", p, err)
	}

	// The published copies are bound to want (this home's pq key). When
	// the vaults have moved on to a key published from another computer
	// with this identity, none of them is restored: the old key opens
	// nothing there, and the caller takes over the vault's key instead
	// (vault.AdoptPublishedPQ, after verifying it).
	if supersededLocally(machineID, localPQ) {
		return nil, fmt.Errorf("pq key: %w; not restoring this computer's previous pq key %s from its published copy: "+
			"the vault lists a newer post-quantum key for machine %s (published from another computer)", localErr, localPQ.Fingerprint, machineID)
	}
	var copies []*types.SealedSeed
	if homeCopy != nil {
		copies = append(copies, homeCopy)
	}
	if VaultSealedSeeds != nil {
		copies = append(copies, VaultSealedSeeds(machineID)...)
	}
	if len(copies) == 0 || want == nil {
		return nil, fmt.Errorf("pq key: %w", localErr)
	}
	errs := []string{localErr.Error()}
	tried := map[string]bool{}
	for _, c := range copies {
		if c == nil || tried[c.Blob] {
			continue
		}
		tried[c.Blob] = true
		pub, err := decodePublishedSeed(c)
		if err != nil {
			errs = append(errs, "published copy: "+err.Error())
			continue
		}
		seed, err := seal.UnsealSeedBound(s, pub, *want)
		if err != nil {
			errs = append(errs, "published copy: "+err.Error())
			continue
		}
		_ = seal.WriteSealed(p, pub) // refresh the local cache (best effort)
		return seed, nil
	}
	return nil, fmt.Errorf("pq key: %s", strings.Join(errs, "; "))
}

// VerifyPublishedPQ checks a pq block published in a vault before this
// machine takes it over as machineID (identity adoption on a fresh home): the
// fingerprint must be that of the public key, and the published sealed seed
// must unseal, with the sealer it names (src.PQSealer) and bound to machineID
// and that fingerprint, to the seed of exactly that public key. It writes
// nothing; on success it returns the bound blob for the local cache.
func VerifyPublishedPQ(machineID string, src *types.KeySource, pq *types.PQInfo) ([]byte, error) {
	blob, _, err := VerifyPublishedPQKey(machineID, src, pq)
	return blob, err
}

// VerifyPublishedPQKey is VerifyPublishedPQ that also returns the verified
// key (so the caller does not unseal, and touch the security key, again).
func VerifyPublishedPQKey(machineID string, src *types.KeySource, pq *types.PQInfo) ([]byte, hybrid.PQKey, error) {
	blob, key, err := verifyPublishedPQ(machineID, src, pq)
	if err != nil {
		return nil, nil, err
	}
	return blob, key, nil
}

func verifyPublishedPQ(machineID string, src *types.KeySource, pq *types.PQInfo) ([]byte, hybrid.PQKey, error) {
	if pq == nil {
		return nil, nil, errors.New("no pq block")
	}
	ek, err := base64.StdEncoding.DecodeString(pq.PublicKey)
	if err != nil || len(ek) == 0 {
		return nil, nil, errors.New("bad pq public key")
	}
	if fp := hybrid.Fingerprint(ek); pq.Fingerprint != fp {
		return nil, nil, fmt.Errorf("pq fingerprint %s is not that of the published pq public key (%s)", pq.Fingerprint, fp)
	}
	if pq.SealedSeed == nil {
		return nil, nil, errors.New("no sealed seed is published for this pq key, so it cannot be verified")
	}
	blob, err := decodePublishedSeed(pq.SealedSeed)
	if err != nil {
		return nil, nil, err
	}
	if src == nil || src.PQSealer != pq.SealedSeed.Sealer {
		return nil, nil, fmt.Errorf("sealer %q does not match the published seed (%q)", srcSealer(src), pq.SealedSeed.Sealer)
	}
	s, err := SealerFor(machineID, src)
	if err != nil {
		return nil, nil, err
	}
	defer CloseSealer(s)
	seed, err := seal.UnsealSeedBound(s, blob, seal.Binding{MachineID: machineID, PQFingerprint: pq.Fingerprint})
	if err != nil {
		return nil, nil, err
	}
	defer clear(seed)
	key, got, err := hybrid.NewMLKEMKeyFromSeed(seed)
	if err != nil {
		return nil, nil, err
	}
	if !bytes.Equal(got, ek) {
		return nil, nil, errors.New("the unsealed seed does not derive the published pq public key")
	}
	return blob, key, nil
}

func srcSealer(src *types.KeySource) string {
	if src == nil {
		return ""
	}
	return src.PQSealer
}

// decodePublishedSeed checks and decodes a pq.sealed_seed record.
func decodePublishedSeed(c *types.SealedSeed) ([]byte, error) {
	if c.V != 1 {
		return nil, fmt.Errorf("unsupported sealed_seed version %d", c.V)
	}
	b, err := base64.StdEncoding.DecodeString(c.Blob)
	if err != nil {
		return nil, fmt.Errorf("bad sealed_seed blob: %w", err)
	}
	if !seal.IsBound(b) {
		return nil, errors.New("sealed_seed blob is not a bound blob")
	}
	if name, err := seal.BlobSealerName(b); err != nil || name != c.Sealer {
		return nil, fmt.Errorf("sealed_seed names sealer %q but the blob was sealed by %q", c.Sealer, name)
	}
	return b, nil
}

// PublishedSealedSeed builds the pq.sealed_seed record of a bound blob.
func PublishedSealedSeed(blob []byte) (*types.SealedSeed, error) {
	if !seal.IsBound(blob) {
		return nil, errors.New("only a bound sealed seed can be published")
	}
	name, err := seal.BlobSealerName(blob)
	if err != nil {
		return nil, err
	}
	return &types.SealedSeed{V: 1, Sealer: name, Blob: base64.StdEncoding.EncodeToString(blob)}, nil
}

// LazyPQKey returns this machine's ML-KEM key without unsealing it yet: the
// seed is unsealed (and the keychain/token touched) on the first
// Decapsulate, which only happens when a v2 wrap is opened. v1-only work on
// an upgraded machine therefore never needs the sealer, e.g. a pull over ssh
// with the login keychain locked.
//
// Like LoadPQKey it returns nil, nil for a machine without
// key_source.pq_sealer. Load errors surface from Decapsulate (and are not
// cached, so a later call retries, e.g. after the keychain was unlocked).
func LazyPQKey(machineID string) (hybrid.PQKey, error) {
	hp, err := vault.GetHomePaths()
	if err != nil {
		return nil, err
	}
	if !vault.FileExists(hp.MachineInfo) {
		return nil, nil
	}
	mi, err := vault.LoadMachineInfoFromFile(hp.MachineInfo)
	if err != nil {
		return nil, err
	}
	if mi.KeySource == nil || mi.KeySource.PQSealer == "" {
		return nil, nil
	}
	if mi.ID != machineID {
		return nil, fmt.Errorf("pq key: machine %q is not this machine (%q)", machineID, mi.ID)
	}
	return &lazyPQKey{machineID: machineID}, nil
}

type lazyPQKey struct {
	machineID string
	mu        sync.Mutex
	key       hybrid.PQKey
	gen       uint64 // pqStateGen when key was loaded
}

// pqStateGen counts the pq key changes this process made to the home
// (SetAdoptedPQKey): a lazy key loaded before one reloads.
var pqStateGen atomic.Uint64

// adoptedPQ is the key this process last took over from a vault (rc2
// finding 7), so a lazy key reloads it without unsealing (and touching the
// security key) again.
var adoptedPQ struct {
	mu        sync.Mutex
	machineID string
	key       hybrid.PQKey
}

// SetAdoptedPQKey records that the home's pq key of machineID was just
// replaced by key (already verified and saved by the caller): lazy keys
// handed out earlier in this process switch to it.
func SetAdoptedPQKey(machineID string, key hybrid.PQKey) {
	adoptedPQ.mu.Lock()
	adoptedPQ.machineID, adoptedPQ.key = machineID, key
	adoptedPQ.mu.Unlock()
	pqStateGen.Add(1)
}

func (l *lazyPQKey) Decapsulate(ct []byte) ([]byte, error) {
	l.mu.Lock()
	if g := pqStateGen.Load(); l.key != nil && l.gen != g {
		l.key = nil
		adoptedPQ.mu.Lock()
		if adoptedPQ.machineID == l.machineID && adoptedPQ.key != nil {
			l.key, l.gen = adoptedPQ.key, g
		}
		adoptedPQ.mu.Unlock()
	}
	if l.key == nil {
		gen := pqStateGen.Load()
		k, err := LoadPQKey(l.machineID)
		if err == nil && k == nil {
			err = errors.New("pq key: machine has no pq sealer configured")
		}
		if err != nil {
			l.mu.Unlock()
			return nil, err
		}
		l.key, l.gen = k, gen
	}
	k := l.key
	l.mu.Unlock()
	return k.Decapsulate(ct)
}

// SetFIDO2SealerForTest replaces the fido2 sealer constructor (tests of
// other packages drive the fido2 flows with a fake authenticator) and
// returns a function restoring the real one.
func SetFIDO2SealerForTest(f func(machineID string) (seal.Sealer, error)) (restore func()) {
	old := newFIDO2SealerFn
	newFIDO2SealerFn = f
	return func() { newFIDO2SealerFn = old }
}
