//go:build !pkcs11 && !tpm_static

package keyprovider

import (
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/types"
)

func TestNewPKCS11SealerStubSuggestsSoftware(t *testing.T) {
	s, err := NewPKCS11Sealer(&types.KeySource{Source: sourcePKCS11}, "m1")
	if err == nil || s != nil {
		t.Fatalf("stub returned sealer %v, err %v", s, err)
	}
	if !strings.Contains(err.Error(), "--sealer software") {
		t.Fatalf("err %q does not suggest --sealer software", err)
	}
}
