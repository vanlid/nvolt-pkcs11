//go:build pkcs11 || tpm_static

package pkcs11

import (
	"errors"
	"testing"
)

// Review rc1 L19: an empty ciphertext (an empty wrapped_key in a hostile
// wrap file) is refused before any token call instead of panicking.
func TestDecryptEmptyCiphertextRefused(t *testing.T) {
	s := &Session{}
	if _, err := s.DecryptOAEPSHA256(0, nil); !errors.Is(err, ErrEmptyCiphertext) {
		t.Fatalf("OAEP: %v", err)
	}
	if _, err := s.DecryptRawRSA(0, []byte{}); !errors.Is(err, ErrEmptyCiphertext) {
		t.Fatalf("raw: %v", err)
	}
}
