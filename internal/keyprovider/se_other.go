//go:build !darwin

package keyprovider

import (
	"errors"

	"github.com/iluxav/nvolt/pkg/core/hybrid"
)

var errSEUnsupported = errors.New("Secure Enclave keys are only supported on macOS (pqvolt machine init --key-type p256 --secure-enclave)")

// NewSecureEnclaveKey: the Secure Enclave only exists on Macs.
func NewSecureEnclaveKey(string) (hybrid.ClassicalKey, []byte, error) {
	return nil, nil, errSEUnsupported
}

// OpenSecureEnclaveKey: the Secure Enclave only exists on Macs.
func OpenSecureEnclaveKey(string) (hybrid.ClassicalKey, error) {
	return nil, errSEUnsupported
}
