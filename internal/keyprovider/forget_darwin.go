//go:build darwin

package keyprovider

import "errors"

// KeychainSeedItemExists reports whether the login keychain holds the ML-KEM
// seed item of machineID (service nvolt-pq, account = machine id). It reads
// only the item's attributes, never its value, so it does not ask for
// keychain access.
func KeychainSeedItemExists(machineID string) (bool, error) {
	k, err := newKeychainSealerFor(keychainService, machineID)
	if err != nil {
		return false, err
	}
	return k.exists()
}

// DeleteKeychainSeedItem removes machineID's ML-KEM seed item from the login
// keychain and checks it is gone; a missing item is not an error.
func DeleteKeychainSeedItem(machineID string) error {
	k, err := newKeychainSealerFor(keychainService, machineID)
	if err != nil {
		return err
	}
	return k.deleteChecked()
}

// exists runs `security find-generic-password` without -w (attributes only).
func (k *keychainSealer) exists() (bool, error) {
	out, code, err := k.run("", "find-generic-password", "-s", k.service, "-a", k.account, k.keychain)
	if err != nil {
		return false, err
	}
	if cerr := classifySecurity(code, out); cerr != nil {
		if errors.Is(cerr, errKeychainNotFound) {
			return false, nil
		}
		return false, cerr
	}
	return true, nil
}

// deleteChecked is Delete plus a check that the item is gone.
func (k *keychainSealer) deleteChecked() error {
	if err := k.Delete(); err != nil {
		return err
	}
	still, err := k.exists()
	if err != nil {
		return err
	}
	if still {
		return errors.New("keychain item " + k.service + "/" + k.account + " is still there after delete-generic-password")
	}
	return nil
}
