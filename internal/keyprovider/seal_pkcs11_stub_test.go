//go:build !pkcs11 && !tpm_static

package keyprovider

import (
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/types"
)

func TestNewPKCS11SealerStubSuggestsV1(t *testing.T) {
	s, err := NewPKCS11Sealer(&types.KeySource{Source: sourcePKCS11}, "m1")
	if err == nil || s != nil {
		t.Fatalf("stub returned sealer %v, err %v", s, err)
	}
	assertPKCS11Fallback(t, err)
	if !strings.Contains(err.Error(), "not built with PKCS#11 support") {
		t.Fatalf("err %q lost its reason", err)
	}
}
