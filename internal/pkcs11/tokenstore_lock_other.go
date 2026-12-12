//go:build !unix && !windows

package pkcs11

// lockFile: no cross-process lock on this OS (no TPM module either); the
// in-process mutex still serialises the backup step.
func lockFile(string) (func(), error) { return func() {}, nil }
