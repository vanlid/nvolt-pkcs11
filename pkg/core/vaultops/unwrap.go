package vaultops

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"

	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/model"
)

// ErrNoPQKey is returned when a v2 wrap is opened without a PQ key.
var ErrNoPQKey = errors.New("this machine has no PQ key loaded")

// Unwrap opens wrapped_keys/<env>/<machineID>.json. ck recovers the classical
// share (v1: RSA-OAEP of the master key itself); pq may be nil for v1 and
// classical-v1 files (it is ignored for them). Reading is not restricted by
// the vault policy: policy hybrid refuses to WRITE classical wraps, but an
// existing one stays readable so the machine can still be upgraded/rewrapped
// (Audit reports it).
// A missing file returns an error wrapping os.ErrNotExist.
func (v Vault) Unwrap(env, machineID string, ck hybrid.ClassicalKey, pq hybrid.PQKey) ([]byte, error) {
	if ck == nil {
		return nil, errors.New("unwrap: no classical key")
	}
	data, err := os.ReadFile(v.wrapPath(env, machineID))
	if err != nil {
		return nil, err
	}
	w1, w2, err := model.ParseWrapped(data)
	if err != nil {
		return nil, fmt.Errorf("failed to parse wrapped key: %w", err)
	}
	if w1 != nil {
		if ck.KeyType() != "rsa" {
			return nil, fmt.Errorf("v1 wrap needs an rsa key, machine key is %s", ck.KeyType())
		}
		ct, err := base64.StdEncoding.DecodeString(w1.WrappedKey)
		if err != nil {
			return nil, fmt.Errorf("failed to decode wrapped key: %w", err)
		}
		mk, err := ck.Recover(ct)
		if err != nil {
			return nil, fmt.Errorf("failed to unwrap key: %w", err)
		}
		return mk, nil
	}

	s, err := sealedFrom(w2)
	if err != nil {
		return nil, err
	}
	ctx := hybrid.Context{MachineID: machineID, Project: v.Project, Environment: env}
	if w2.IsClassical() {
		mk, err := hybrid.UnwrapClassical(s, ctx, ck)
		if err != nil {
			return nil, fmt.Errorf("failed to unwrap key: %w", err)
		}
		return mk, nil
	}
	if pq == nil {
		return nil, ErrNoPQKey
	}
	mk, err := hybrid.Unwrap(s, ctx, ck, pq)
	if err != nil {
		return nil, fmt.Errorf("failed to unwrap key: %w", err)
	}
	return mk, nil
}

// sealedFrom decodes the base64 fields of a v2 wrap; ParseWrapped validates
// only the algorithm fields, so empty or malformed values are caught here.
func sealedFrom(w *model.WrappedKeyV2) (*hybrid.Sealed, error) {
	dec := func(name, s string) ([]byte, error) {
		if s == "" {
			return nil, fmt.Errorf("wrapped key v2: empty %s", name)
		}
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			return nil, fmt.Errorf("wrapped key v2: bad %s: %w", name, err)
		}
		return b, nil
	}
	s := &hybrid.Sealed{ClassicalAlg: w.Classical.Alg, PQAlg: w.PQ.Alg}
	var err error
	if s.ClassicalCT, err = dec("classical.ct", w.Classical.CT); err != nil {
		return nil, err
	}
	if !w.IsClassical() { // classical-v1 has no pq part (ParseWrapped checked)
		if s.PQCT, err = dec("pq.ct", w.PQ.CT); err != nil {
			return nil, err
		}
	}
	if s.Nonce, err = dec("nonce", w.Nonce); err != nil {
		return nil, err
	}
	if s.Ciphertext, err = dec("wrapped_key", w.WrappedKey); err != nil {
		return nil, err
	}
	return s, nil
}
