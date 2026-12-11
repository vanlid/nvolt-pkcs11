//go:build !windows && !darwin && !(linux && pkcs11)

package keyprovider

import (
	"runtime"

	"github.com/iluxav/nvolt/pkg/core/seal"
)

// fido2Unavailable is the error of a build without a FIDO2 binding: the
// no-pkcs11 static Linux build (purego would make it dynamically linked)
// and OSes other than Windows, macOS and Linux. SealerFor swaps in the
// PKCS#11 suggestion for a PKCS#11 machine (withKeySourceFallback).
func fido2Unavailable() error {
	if runtime.GOOS == "linux" {
		return &fallbackError{reason: "this pqvolt build has no FIDO2 support (the static no-PKCS#11 Linux build " +
			"cannot load libfido2); use the pqvolt-linux-<arch> release binary (built with -tags pkcs11) " +
			"with libfido2 installed (`apt install libfido2-1`) for the fido2 sealer"}
	}
	return &fallbackError{reason: "the fido2 sealer needs Windows, macOS or Linux"}
}

// fido2Available reports whether the fido2 sealer can work here.
func fido2Available() error { return fido2Unavailable() }

// fido2AutoReady: --sealer auto never picks fido2 in this build.
func fido2AutoReady() error { return fido2Unavailable() }

// NewFIDO2Sealer is the stub of seal_fido2_windows.go / seal_fido2_libfido2.go.
func NewFIDO2Sealer(_ string) (seal.Sealer, error) { return nil, fido2Unavailable() }

// NewFIDO2SealerWithCredential is the stub of seal_fido2_windows.go /
// seal_fido2_libfido2.go (there: only for re-sealing a blob that just
// unsealed in the same run; `machine upgrade --force` recovery uses
// NewFIDO2Sealer).
func NewFIDO2SealerWithCredential(_ string, _ []byte) (seal.Sealer, error) {
	return nil, fido2Unavailable()
}

// FIDO2PINAskedByWindows: never in this build (no fido2 sealer at all).
func FIDO2PINAskedByWindows() bool { return false }
