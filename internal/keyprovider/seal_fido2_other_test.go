//go:build !windows

package keyprovider

import (
	"strings"
	"testing"
)

func TestFIDO2SealerWindowsOnly(t *testing.T) {
	for _, f := range []func() error{
		func() error { _, err := NewFIDO2Sealer("m-1"); return err },
		func() error { _, err := NewFIDO2SealerWithCredential("m-1", []byte{1}); return err },
	} {
		if err := f(); err == nil || !strings.Contains(err.Error(), "fido2 sealer is Windows-only in this release") {
			t.Fatalf("err = %v", err)
		}
	}
}
