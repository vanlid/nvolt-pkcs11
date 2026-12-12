package members

import (
	"errors"
	"fmt"
)

// Sentinel errors of signed vaults. They live here, the lowest signed-vault
// package, so that members, trust and vaultops return the same values;
// pkg/core/vaultops re-exports them (vaultops.ErrUnverified, ...).
var (
	// ErrUnverified: a file or record failed verification and is not used.
	ErrUnverified = errors.New("signed vault: unverified")
	// ErrKeyChanged: a machine's signing key changed without a change signed
	// by its previous key (or a re-admission).
	ErrKeyChanged = errors.New("signed vault: machine key changed")
	// ErrEnvFork: an environment's key changed without a handover, or a
	// known environment was re-created.
	ErrEnvFork = errors.New("signed vault: environment key fork")
	// ErrStaleKey: a secret or wrap holds an older master key.
	ErrStaleKey = errors.New("signed vault: older key")
	// ErrVaultIDMismatch: the vault's ID differs from the pinned one. It does
	// not wrap ErrUnverified.
	ErrVaultIDMismatch = errors.New("signed vault: vault ID mismatch")
	// ErrDowngrade: a location pinned as signed shows no genesis or marker.
	// It does not wrap ErrUnverified.
	ErrDowngrade = errors.New("signed vault: downgrade")
	// ErrNotPinned: the vault ID has not been confirmed on this machine yet.
	ErrNotPinned = errors.New("signed vault: not pinned")
)

// Error is a signed-vault error with an exact text that matches (errors.Is)
// one or more sentinel errors.
type Error struct {
	Text string
	Kind []error
}

func (e *Error) Error() string { return e.Text }

// Is matches every sentinel in Kind.
func (e *Error) Is(target error) bool {
	for _, k := range e.Kind {
		if k == target {
			return true
		}
	}
	return false
}

// Errorf builds an *Error whose text is the formatted message, matching kinds.
func Errorf(kinds []error, format string, args ...any) error {
	return &Error{Text: fmt.Sprintf(format, args...), Kind: kinds}
}

// Unverified builds an error matching ErrUnverified with the given text.
func Unverified(format string, args ...any) error {
	return Errorf([]error{ErrUnverified}, format, args...)
}

// H12 is the short form of a record hash used in messages: the first 12 hex
// digits after "sha256:".
func H12(hash string) string { return hexPrefix(hash, 12) }

// H16 is the first 16 hex digits after "sha256:" (record file names).
func H16(hash string) string { return hexPrefix(hash, 16) }

func hexPrefix(hash string, n int) string {
	const p = "sha256:"
	h := hash
	if len(h) >= len(p) && h[:len(p)] == p {
		h = h[len(p):]
	}
	if len(h) > n {
		h = h[:n]
	}
	return h
}
