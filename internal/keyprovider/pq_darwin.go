//go:build darwin

package keyprovider

// newKeychainSealer is the macOS login-keychain sealer for this machine:
// service "nvolt-pq" (keychainService), account = machine id, value = hex
// seed, in the real user's login keychain (see keychain_darwin.go).
func newKeychainSealer(machineID string) (sealerWithDelete, error) {
	k, err := newKeychainSealerFor(keychainService, machineID)
	if err != nil {
		return nil, err // not a typed nil *keychainSealer in the interface
	}
	return k, nil
}
