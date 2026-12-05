//go:build pkcs11 && !windows

package pkcs11

import (
	"bytes"
	"encoding/binary"
	"testing"
	"unsafe"
)

// TestPackMechECDHWindowsLayout asserts the Windows (LLP64) CK_MECHANISM +
// CK_ECDH1_DERIVE_PARAMS marshaling for both ABIs (item 17 ledger):
//
//	pack(1):  kdf@0, ulSharedDataLen@4, pSharedData@8 (ptr8), ulPublicDataLen@16, pPublicData@20 (ptr8)   size 28
//	natural:  kdf@0, ulSharedDataLen@4, pSharedData@8 (ptr8), ulPublicDataLen@16, pPublicData@24 (ptr8)   size 32
//
// wolfPKCS11 requires ulParameterLen == sizeof(CK_ECDH1_DERIVE_PARAMS)
// exactly, so the size must follow the module's packing like OAEP does.
func TestPackMechECDHWindowsLayout(t *testing.T) {
	pub := bytes.Repeat([]byte{0x04}, 65)
	for _, c := range []struct {
		packed          bool
		size, pubPtrOff int
	}{{true, 28, 20}, {false, 32, 24}} {
		buf := packMechECDHWindows(CKM_ECDH1_DERIVE, CKD_NULL, pub, c.packed)
		hdr, paramOff, lenOff := mechLayout(c.packed)
		if got := binary.LittleEndian.Uint32(buf[0:]); got != uint32(CKM_ECDH1_DERIVE) {
			t.Fatalf("packed=%v mechanism %#x", c.packed, got)
		}
		if got := binary.LittleEndian.Uint32(buf[lenOff:]); got != uint32(c.size) {
			t.Fatalf("packed=%v ulParameterLen %d, want %d", c.packed, got, c.size)
		}
		if p := binary.LittleEndian.Uint64(buf[paramOff:]); p != uint64(uintptr(unsafe.Pointer(&buf[hdr]))) {
			t.Fatalf("packed=%v pParameter does not point after the header", c.packed)
		}
		prm := buf[hdr : hdr+c.size]
		if binary.LittleEndian.Uint32(prm[0:]) != uint32(CKD_NULL) {
			t.Fatalf("packed=%v kdf", c.packed)
		}
		if binary.LittleEndian.Uint32(prm[4:]) != 0 || binary.LittleEndian.Uint64(prm[8:]) != 0 {
			t.Fatalf("packed=%v shared data must be empty/NULL", c.packed)
		}
		if binary.LittleEndian.Uint32(prm[16:]) != uint32(len(pub)) {
			t.Fatalf("packed=%v ulPublicDataLen", c.packed)
		}
		pp := binary.LittleEndian.Uint64(prm[c.pubPtrOff:])
		pubOff := hdr + c.size
		if pp != uint64(uintptr(unsafe.Pointer(&buf[pubOff]))) || !bytes.Equal(buf[pubOff:pubOff+len(pub)], pub) {
			t.Fatalf("packed=%v pPublicData does not point at the copied point", c.packed)
		}
		if len(buf) != pubOff+len(pub) {
			t.Fatalf("packed=%v buffer length %d", c.packed, len(buf))
		}
	}
}
