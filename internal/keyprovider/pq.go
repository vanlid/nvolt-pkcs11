package keyprovider

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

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

// ErrSealerNotBuilt is returned for sealers this binary does not contain yet
// (TPM and FIDO2 arrive with plan C).
var ErrSealerNotBuilt = errors.New("sealer not built in this binary (plan C)")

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
// Each sealer is its own case so plan C can replace "tpm"/"fido2" without
// touching the others.
func SealerFor(machineID string, src *types.KeySource) (seal.Sealer, error) {
	if src == nil || src.PQSealer == "" {
		return nil, errors.New("no pq sealer configured for this machine (run `nvolt machine upgrade`)")
	}
	switch src.PQSealer {
	case SealerSoftware:
		return newSoftwareSealer()
	case SealerKeychain:
		return keychainSealerFor(machineID)
	case SealerTPM:
		return nil, fmt.Errorf("tpm: %w", ErrSealerNotBuilt)
	case SealerFIDO2:
		return nil, fmt.Errorf("fido2: %w", ErrSealerNotBuilt)
	default:
		return nil, fmt.Errorf("unknown pq sealer %q", src.PQSealer)
	}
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
// `nvolt machine upgrade`, so once it is set a missing or unreadable sealed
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

// UnsealSeed reads and unseals this machine's sealed seed with the sealer
// named by src.PQSealer. The caller clears the returned seed.
func UnsealSeed(machineID string, src *types.KeySource) ([]byte, error) {
	p, err := SealedPath(machineID)
	if err != nil {
		return nil, err
	}
	blob, err := os.ReadFile(p)
	if err != nil {
		return nil, fmt.Errorf("pq key: cannot read sealed seed %s: %w", p, err)
	}
	s, err := SealerFor(machineID, src)
	if err != nil {
		return nil, err
	}
	seed, err := seal.UnsealSeed(s, blob)
	if err != nil {
		return nil, fmt.Errorf("pq key: unseal %s: %w", p, err)
	}
	return seed, nil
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
}

func (l *lazyPQKey) Decapsulate(ct []byte) ([]byte, error) {
	l.mu.Lock()
	if l.key == nil {
		k, err := LoadPQKey(l.machineID)
		if err == nil && k == nil {
			err = errors.New("pq key: machine has no pq sealer configured")
		}
		if err != nil {
			l.mu.Unlock()
			return nil, err
		}
		l.key = k
	}
	k := l.key
	l.mu.Unlock()
	return k.Decapsulate(ct)
}
