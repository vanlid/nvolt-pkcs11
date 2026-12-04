//go:build !darwin

package keyprovider

import "errors"

// newKeychainSealer: the login keychain only exists on macOS.
func newKeychainSealer(string) (sealerWithDelete, error) {
	return nil, errors.New("keychain sealer is only available on macOS")
}
