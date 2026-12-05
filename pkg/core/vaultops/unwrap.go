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

// ErrNonHybridWrap is returned (wrapped) by Unwrap when the vault demands a
// hybrid wrap but the file is a v1 (RSA-OAEP) or classical-v1 wrap.
var ErrNonHybridWrap = errors.New("wrap is not hybrid")

// Unwrap opens wrapped_keys/<env>/<machineID>.json. ck recovers the classical
// share (v1: RSA-OAEP of the master key itself); pq may be nil for v1 and
// classical-v1 files (it is ignored for them).
//
// Fail closed (rc2 item 25 B): a non-hybrid wrap (upstream v1 or
// classical-v1) is refused with ErrNonHybridWrap, naming the machine and the
// fix, when
//   - the vault policy is min_scheme hybrid (every wrap must be hybrid), or
//   - the vault carries the hybrid marker and the machine is a pq machine
//     (its vault record has a pq block, or the caller passes a pq key): such a
//     machine always gets hybrid wraps, so a classical one is a downgrade or a
//     wrap never rewrapped.
//
// RSA/EC machines without a pq block keep reading their classical wraps under
// policy v1, marker or not (item 20F). The recovery path is `machine upgrade`
// (UnwrapForUpgrade) or a rewrap by another machine (rotate / Rewrap).
// A missing file returns an error wrapping os.ErrNotExist.
func (v Vault) Unwrap(env, machineID string, ck hybrid.ClassicalKey, pq hybrid.PQKey) ([]byte, error) {
	return v.unwrap(env, machineID, ck, pq, true)
}

// UnwrapForUpgrade is Unwrap without the non-hybrid refusal. It exists only
// for `machine upgrade`, which opens the machine's own v1/classical wraps to
// rewrite them as hybrid (the fix Unwrap's refusal points to). Nothing else
// may use it.
func (v Vault) UnwrapForUpgrade(env, machineID string, ck hybrid.ClassicalKey, pq hybrid.PQKey) ([]byte, error) {
	return v.unwrap(env, machineID, ck, pq, false)
}

// NonHybridWrapError is the refusal behind ErrNonHybridWrap (errors.Is
// matches it). Error() is the CLI wording, with both fixes; PhoneMessage is
// the wording for a phone, which cannot run `machine upgrade`.
type NonHybridWrapError struct {
	MachineID, Env, Scheme string
	Reason                 string // why a hybrid wrap is required
	CannotCheck            bool   // the machine record could not be read
}

func (e *NonHybridWrapError) Is(target error) bool { return target == ErrNonHybridWrap }

func (e *NonHybridWrapError) Error() string {
	if e.CannotCheck {
		return fmt.Sprintf("%v: machine %s holds a %s wrap in environment %s of a hybrid vault and %s; refused", ErrNonHybridWrap, e.MachineID, e.Scheme, e.Env, e.Reason)
	}
	return fmt.Sprintf("%v: machine %s holds a %s wrap in environment %s, but %s; refused (fix: run `pqvolt machine upgrade` on machine %s (it rewraps its own wraps as hybrid), or have another machine with access rewrap it (`pqvolt rotate -e %s`, or Re-wrap in the app))",
		ErrNonHybridWrap, e.MachineID, e.Scheme, e.Env, e.Reason, e.MachineID, e.Env)
}

// PhoneMessage is the refusal text for a phone (pkg/mobile), without the
// ErrNonHybridWrap prefix: only a re-wrap from another device or computer
// with access fixes it.
func (e *NonHybridWrapError) PhoneMessage() string {
	return fmt.Sprintf("this device (machine %s) holds a %s wrap in environment %s, but %s; refused. Fix: on another phone or computer that has access to %s, Re-wrap %s (app: Access screen) or run `pqvolt rotate -e %s`, then sync here",
		e.MachineID, e.Scheme, e.Env, e.Reason, e.Env, e.MachineID, e.Env)
}

// checkHybridRequired returns a *NonHybridWrapError when the vault requires
// a hybrid wrap for machineID; scheme is "v1" or "classical-v1".
func (v Vault) checkHybridRequired(env, machineID, scheme string, pq hybrid.PQKey) error {
	pol, err := model.LoadPolicy(v.machinesParent())
	if err != nil {
		return err
	}
	e := &NonHybridWrapError{MachineID: machineID, Env: env, Scheme: scheme}
	if pol.MinScheme == "hybrid" {
		e.Reason = "the vault policy requires hybrid"
		return e
	}
	if !v.hasMarker() {
		return nil
	}
	isPQ := pq != nil
	if !isPQ {
		m, err := v.findMachine(machineID)
		if err != nil {
			e.Reason, e.CannotCheck = fmt.Sprintf("its machine record cannot be read (%v)", err), true
			return e
		}
		isPQ = m.PQ != nil
	}
	if isPQ {
		e.Reason = "it has a post-quantum key and the vault is hybrid"
		return e
	}
	return nil
}

func (v Vault) unwrap(env, machineID string, ck hybrid.ClassicalKey, pq hybrid.PQKey, strict bool) ([]byte, error) {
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
	if strict && (w1 != nil || w2.IsClassical()) {
		scheme := "v1"
		if w1 == nil {
			scheme = model.SchemeClassical
		}
		if err := v.checkHybridRequired(env, machineID, scheme, pq); err != nil {
			return nil, err
		}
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
