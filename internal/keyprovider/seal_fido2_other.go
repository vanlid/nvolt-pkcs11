//go:build !windows

package keyprovider

import (
	"errors"

	"github.com/iluxav/nvolt/pkg/core/seal"
)

var errFIDO2WindowsOnly = errors.New("fido2 sealer is Windows-only in this release; " + suggestSoftware)

// NewFIDO2Sealer is the non-Windows stub of seal_fido2_windows.go.
func NewFIDO2Sealer(_ string) (seal.Sealer, error) { return nil, errFIDO2WindowsOnly }

// NewFIDO2SealerWithCredential is the non-Windows stub of seal_fido2_windows.go
// (there: only for re-sealing a blob that just unsealed in the same run;
// `machine upgrade --force` recovery uses NewFIDO2Sealer).
func NewFIDO2SealerWithCredential(_ string, _ []byte) (seal.Sealer, error) {
	return nil, errFIDO2WindowsOnly
}
