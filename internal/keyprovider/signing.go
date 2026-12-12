package keyprovider

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"

	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/types"
)

// ErrNoPQForSigning: a signed vault needs this machine's post-quantum key
// (the signing seed is wrapped to the classical and the ML-KEM key).
var ErrNoPQForSigning = errors.New("signed vaults need a post-quantum key on this machine: run 'pqvolt machine upgrade' first, or create the vault with --unsigned")

// SigningPath is where this machine keeps its wrapped signing seed:
// <nvolt root>/sig/<machineID>.json (JSON types.WrappedSigningSeed, 0600).
// It is not secret (only this machine's keys open it) and is kept so the
// machine can sign before its machine file is published anywhere, like
// pq/<id>.sealed.
func SigningPath(machineID string) (string, error) {
	hp, err := vault.GetHomePaths()
	if err != nil {
		return "", err
	}
	return filepath.Join(hp.Root, "sig", machineID+".json"), nil
}

func readLocalSeed(machineID string) (*types.WrappedSigningSeed, string, error) {
	p, err := SigningPath(machineID)
	if err != nil {
		return nil, "", err
	}
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, p, nil
	}
	if err != nil {
		return nil, p, err
	}
	var w types.WrappedSigningSeed
	if err := json.Unmarshal(b, &w); err != nil {
		return nil, p, fmt.Errorf("signing seed %s: %w", p, err)
	}
	return &w, p, nil
}

func writeLocalSeed(p string, w *types.WrappedSigningSeed) error {
	b, err := json.MarshalIndent(w, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	return vault.WriteFileAtomic(p, append(b, '\n'), vault.PrivateKeyPerm)
}

// EnsureSigningInfo returns this machine's signing block, creating it once:
// a random signing seed wrapped to the machine's own classical and pq keys
// (members.NewSigningInfo), saved in sig/<id>.json and in machine-info.json.
// An existing block is kept (the signing key of a machine never changes
// here); the local file is rewritten from it when missing or different.
// mi is this machine's machine-info (updated in place).
func EnsureSigningInfo(mi *types.MachineInfo) (*types.SigningInfo, error) {
	if mi == nil || mi.ID == "" {
		return nil, errors.New("signing: no machine identity")
	}
	if mi.PQ == nil {
		return nil, ErrNoPQForSigning
	}
	local, p, err := readLocalSeed(mi.ID)
	if err != nil {
		return nil, err
	}
	if mi.Signing != nil {
		w := mi.Signing.WrappedSeed
		if w == nil {
			return nil, fmt.Errorf("signing: machine-info.json of %s has a signing block without a wrapped seed", mi.ID)
		}
		if w.Classical.PublicKeyFingerprint != mi.Fingerprint || w.PQ.PublicKeyFingerprint != mi.PQ.Fingerprint {
			return nil, fmt.Errorf("signing: %s's signing seed is wrapped for other keys than this machine's (run 'pqvolt machine upgrade')", mi.ID)
		}
		if local == nil || !reflect.DeepEqual(local, w) {
			if err := writeLocalSeed(p, w); err != nil {
				return nil, err
			}
		}
		return mi.Signing, nil
	}
	seed, err := sign.GenerateSeed()
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	si, err := members.NewSigningInfo(mi, seed)
	if err != nil {
		return nil, err
	}
	if err := writeLocalSeed(p, si.WrappedSeed); err != nil {
		return nil, err
	}
	hp, err := vault.GetHomePaths()
	if err != nil {
		return nil, err
	}
	mi.Signing = si
	if err := vault.SaveMachineInfo(hp.MachineInfo, mi); err != nil {
		mi.Signing = nil
		return nil, err
	}
	return si, nil
}

// LoadSigner opens this machine's signing key: the wrapped seed in
// sig/<id>.json first, else the published copy in mi.Signing; the derived
// public key must be mi.Signing.Public (members.OpenSigningSeed). The caller
// wipes the key.
func LoadSigner(mi *types.MachineInfo, ck hybrid.ClassicalKey, pq hybrid.PQKey) (*sign.PrivateKey, error) {
	if mi == nil || mi.Signing == nil {
		return nil, errors.New("this machine has no signing key yet (it is created when it joins or creates a signed vault)")
	}
	if ck == nil || pq == nil {
		return nil, ErrNoPQForSigning
	}
	local, p, err := readLocalSeed(mi.ID)
	if err != nil {
		return nil, err
	}
	m := *mi
	si := *mi.Signing
	if local != nil {
		si.WrappedSeed = local
	}
	m.Signing = &si
	k, err := members.OpenSigningSeed(&m, ck, pq)
	if err != nil {
		if local != nil {
			return nil, fmt.Errorf("cannot open this machine's signing seed %s: %w", p, err)
		}
		return nil, fmt.Errorf("cannot open this machine's signing seed: %w", err)
	}
	return k, nil
}
