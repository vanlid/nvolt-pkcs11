package selfupdate

import (
	"testing"

	"github.com/iluxav/nvolt/pkg/core/release"
)

func TestVariantFromTags(t *testing.T) {
	for _, tt := range []struct {
		pkcs11, tpmStatic bool
		want              string
	}{
		{true, false, release.VariantPlain},
		{false, false, release.VariantNoPKCS11Static},
		{false, true, release.VariantTPMStatic},
		{true, true, release.VariantTPMStatic},
	} {
		if got := variantFromTags(tt.pkcs11, tt.tpmStatic); got != tt.want {
			t.Errorf("variantFromTags(%v, %v) = %s, want %s", tt.pkcs11, tt.tpmStatic, got, tt.want)
		}
	}
}
