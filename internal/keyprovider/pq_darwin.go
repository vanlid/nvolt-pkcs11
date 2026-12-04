//go:build darwin

package keyprovider

import (
	"errors"

	"github.com/iluxav/nvolt/pkg/core/seal"
)

// newKeychainSealer is the macOS login-keychain sealer hook (service
// "nvolt-pq", account = machine id). Plan B Task 4 implements it.
func newKeychainSealer(machineID string) (seal.Sealer, error) {
	_ = machineID
	return nil, errors.New("keychain sealer not built yet")
}
