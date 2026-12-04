//go:build !darwin

package keyprovider

import (
	"errors"

	"github.com/iluxav/nvolt/pkg/core/seal"
)

// newKeychainSealer: the login keychain only exists on macOS.
func newKeychainSealer(string) (seal.Sealer, error) {
	return nil, errors.New("keychain sealer not built yet (macOS only)")
}
