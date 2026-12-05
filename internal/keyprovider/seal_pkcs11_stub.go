//go:build !pkcs11 && !tpm_static

package keyprovider

import (
	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/types"
)

// NewPKCS11Sealer is the default build's stub for seal_pkcs11.go: with no
// PKCS#11 loader compiled in there is no token to seal with.
func NewPKCS11Sealer(_ *types.KeySource, _ string) (seal.Sealer, error) {
	return nil, pkcs11Fallback("this pqvolt was not built with PKCS#11 support, so the tpm sealer is unavailable")
}

// BeginTPMSealKeyRotation: no token without PKCS#11 support.
func BeginTPMSealKeyRotation(src *types.KeySource, machineID string) error {
	_, err := NewPKCS11Sealer(src, machineID)
	return err
}

// FinishTPMSealKeyRotation: nothing to destroy without PKCS#11 support.
func FinishTPMSealKeyRotation(*types.KeySource, string) (bool, error) { return false, nil }
