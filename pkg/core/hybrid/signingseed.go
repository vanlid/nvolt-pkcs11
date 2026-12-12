package hybrid

import (
	"errors"
	"fmt"
)

// signingSeedInfoPrefix separates a machine's self-wrapped signing seed from
// master-key wraps ("nvolt/wrap/v2") and classical wraps
// ("nvolt/wrap/classical-v1"): one never opens as another.
const signingSeedInfoPrefix = "pqvolt/wrap/signing-seed/v1"

// SigningSeedSize is the length of a signing seed (sign.SeedSize).
const SigningSeedSize = 32

var errSigningSeedNeedsPQ = errors.New("hybrid: a signing seed needs an ML-KEM key")

// WrapSigningSeed wraps a machine's 32-byte signing seed to the machine's own
// hybrid key: the hybrid-v1 combiner with info prefix
// "pqvolt/wrap/signing-seed/v1", bound to machineID (project and environment
// empty). The recipient must have an ML-KEM key: classical-only machines
// cannot be members of a signed vault.
func WrapSigningSeed(r Recipient, machineID string, seed []byte) (*Sealed, error) {
	if len(seed) != SigningSeedSize {
		return nil, fmt.Errorf("hybrid: signing seed must be %d bytes, got %d", SigningSeedSize, len(seed))
	}
	if len(r.PQPub) == 0 {
		return nil, errSigningSeedNeedsPQ
	}
	return wrapWith(signingSeedInfoPrefix, r, Context{MachineID: machineID}, seed)
}

// UnwrapSigningSeed opens a WrapSigningSeed wrap for machineID with the
// machine's classical and ML-KEM keys. A wrap without a pq part is refused.
func UnwrapSigningSeed(s *Sealed, machineID string, ck ClassicalKey, pq PQKey) ([]byte, error) {
	if s != nil && s.PQAlg == "" && len(s.PQCT) == 0 {
		return nil, errSigningSeedNeedsPQ
	}
	seed, err := unwrapWith(signingSeedInfoPrefix, s, Context{MachineID: machineID}, ck, pq)
	if err != nil {
		return nil, err
	}
	if len(seed) != SigningSeedSize {
		clear(seed)
		return nil, fmt.Errorf("hybrid: signing seed must be %d bytes, got %d", SigningSeedSize, len(seed))
	}
	return seed, nil
}
