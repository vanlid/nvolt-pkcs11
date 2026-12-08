package pkcs11

import (
	"encoding/binary"
	"errors"
	"testing"
)

// TestCheckSealingKeyAttrs: only an AES key that is sensitive and
// non-extractable passes; CK_ULONG may be 4 or 8 bytes.
func TestCheckSealingKeyAttrs(t *testing.T) {
	aes8 := binary.NativeEndian.AppendUint64(nil, uint64(CKK_AES))
	aes4 := binary.NativeEndian.AppendUint32(nil, uint32(CKK_AES))
	des3 := binary.NativeEndian.AppendUint64(nil, 0x15)
	for _, tc := range []struct {
		name           string
		kt, sens, extr []byte
		ok             bool
	}{
		{"good 8", aes8, []byte{1}, []byte{0}, true},
		{"good 4", aes4, []byte{1}, []byte{0}, true},
		{"extractable", aes8, []byte{1}, []byte{1}, false},
		{"not sensitive", aes8, []byte{0}, []byte{0}, false},
		{"not AES", des3, []byte{1}, []byte{0}, false},
		{"empty", nil, nil, nil, false},
		{"odd key type", []byte{1, 2, 3}, []byte{1}, []byte{0}, false},
	} {
		err := checkSealingKeyAttrs(tc.kt, tc.sens, tc.extr)
		if (err == nil) != tc.ok {
			t.Errorf("%s: err = %v", tc.name, err)
		}
		if err != nil && !errors.Is(err, ErrWeakSecretKey) {
			t.Errorf("%s: %v does not wrap ErrWeakSecretKey", tc.name, err)
		}
	}
}
