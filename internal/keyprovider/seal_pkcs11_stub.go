//go:build !pkcs11 && !tpm_static

package keyprovider

import (
	"errors"

	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/types"
)

// NewPKCS11Sealer is the default build's stub for seal_pkcs11.go: with no
// PKCS#11 loader compiled in there is no token to seal with.
func NewPKCS11Sealer(_ *types.KeySource, _ string) (seal.Sealer, error) {
	return nil, errors.New("this nvolt was not built with PKCS#11 support, so the tpm sealer is unavailable; " +
		suggestSoftware)
}
