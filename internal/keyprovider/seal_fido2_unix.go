//go:build darwin || (linux && pkcs11)

package keyprovider

import "github.com/iluxav/nvolt/pkg/core/seal"

// The fido2 sealer on macOS and Linux: always libfido2
// (seal_fido2_libfido2.go). NVOLT_FIDO2_DIRECT is a Windows setting and is
// ignored here.

// fido2Available reports whether the fido2 sealer can work here: nil when
// libfido2 loads; else the error says what to install.
func fido2Available() error { return libfido2Available() }

// fido2AutoReady is whether --sealer auto may pick fido2 here (see
// libfido2AutoReady).
func fido2AutoReady() error { return libfido2AutoReady() }

// FIDO2PINAskedByWindows reports whether Windows, not pqvolt, asks for the
// FIDO2 PIN (so the shared PIV/FIDO2 PIN setting cannot apply): never here.
func FIDO2PINAskedByWindows() bool { return false }

// NewFIDO2Sealer returns the "fido2" sealer for machineID: AES-256-GCM under
// a key derived from a YubiKey FIDO2 hmac-secret (WebAuthn PRF) output via
// libfido2, byte-compatible with the Windows (webauthn.dll) sealer. It
// loads libfido2 but touches no security key; the first Seal creates
// exactly one non-resident credential (RP ID nvolt.local, user = machineID).
func NewFIDO2Sealer(machineID string) (seal.Sealer, error) {
	return NewFIDO2SealerWithCredential(machineID, nil)
}

// NewFIDO2SealerWithCredential is NewFIDO2Sealer reusing an existing
// credential ID (see the Windows version for when that is allowed: only to
// re-seal a blob that just unsealed in the same run; `machine upgrade
// --force` recovery uses NewFIDO2Sealer). A nil credID behaves as
// NewFIDO2Sealer.
func NewFIDO2SealerWithCredential(machineID string, credID []byte) (seal.Sealer, error) {
	return newLibfido2Sealer(machineID, credID)
}
