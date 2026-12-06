//go:build !darwin

package keyprovider

import "errors"

// KeychainSeedItemExists: the login keychain only exists on macOS.
func KeychainSeedItemExists(string) (bool, error) { return false, nil }

// DeleteKeychainSeedItem: the login keychain only exists on macOS.
func DeleteKeychainSeedItem(string) error {
	return errors.New("the login keychain is only available on macOS")
}
