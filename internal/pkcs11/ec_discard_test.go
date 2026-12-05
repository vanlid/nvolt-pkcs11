//go:build pkcs11 || tpm_static

package pkcs11

import (
	"errors"
	"strings"
	"testing"
)

// Discarding an exposed key reports a failed C_DestroyObject: the user must
// learn that an extractable key may still be on the token.
func TestDiscardExposedReportsDestroyErrors(t *testing.T) {
	var destroyed []Object
	ok := func(o Object) error { destroyed = append(destroyed, o); return nil }
	if err := discardExposedKey(ErrECScalarExposed, ok, 7, 8); !errors.Is(err, ErrECScalarExposed) || strings.Contains(err.Error(), "C_DestroyObject") {
		t.Fatalf("clean discard: %v", err)
	}
	if len(destroyed) != 2 {
		t.Fatalf("destroyed %v", destroyed)
	}
	fail := func(o Object) error {
		if o == 7 {
			return errors.New("C_DestroyObject: CKR_ACTION_PROHIBITED")
		}
		return nil
	}
	err := discardExposedKey(ErrECScalarExposed, fail, 7, 8)
	if !errors.Is(err, ErrECScalarExposed) || !strings.Contains(err.Error(), "CKR_ACTION_PROHIBITED") || !strings.Contains(err.Error(), "may still be on the token") {
		t.Fatalf("failed discard: %v", err)
	}
}
