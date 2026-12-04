//go:build pkcs11 && !windows

package pkcs11

import (
	"bytes"
	"encoding/binary"
	"testing"
	"unsafe"
)

// TestPackMechGCMWindowsLayout asserts the Windows (LLP64) CK_MECHANISM +
// CK_GCM_PARAMS marshaling for both ABIs. CK_GCM_PARAMS is
//
//	pIv@0 (ptr8), ulIvLen@8, ulIvBits@12, pAAD@16 (ptr8), ulAADLen@24, ulTagBits@28   size 32
//
// identically under pack(1) and natural alignment (both pointers already fall
// on 8-byte boundaries), so only the enclosing CK_MECHANISM header differs.
// The IV and AAD are stored in the same buffer, and pIv/pAAD must point at
// them (a copy-then-point layout would leave dangling interior pointers).
func TestPackMechGCMWindowsLayout(t *testing.T) {
	iv := bytes.Repeat([]byte{0xA1}, 12)
	aad := []byte("nvolt/seal/tpm|m1")
	for _, packed := range []bool{true, false} {
		buf := packMechGCMWindows(CKM_AES_GCM, iv, aad, 128, packed)
		size, paramOff, lenOff := mechLayout(packed)
		if got := binary.LittleEndian.Uint32(buf[0:]); got != uint32(CKM_AES_GCM) {
			t.Fatalf("packed=%v mechanism = %#x", packed, got)
		}
		if got := binary.LittleEndian.Uint32(buf[lenOff:]); got != winGCMSize {
			t.Fatalf("packed=%v ulParameterLen = %d, want %d", packed, got, winGCMSize)
		}
		p := binary.LittleEndian.Uint64(buf[paramOff:])
		if p != uint64(uintptr(unsafe.Pointer(&buf[size]))) {
			t.Fatalf("packed=%v pParameter does not point at the params after the header", packed)
		}
		g := buf[size : size+winGCMSize]
		ivPtr := binary.LittleEndian.Uint64(g[0:])
		aadPtr := binary.LittleEndian.Uint64(g[16:])
		if binary.LittleEndian.Uint32(g[8:]) != 12 || binary.LittleEndian.Uint32(g[12:]) != 96 {
			t.Fatalf("packed=%v ulIvLen/ulIvBits = %d/%d", packed,
				binary.LittleEndian.Uint32(g[8:]), binary.LittleEndian.Uint32(g[12:]))
		}
		if binary.LittleEndian.Uint32(g[24:]) != uint32(len(aad)) || binary.LittleEndian.Uint32(g[28:]) != 128 {
			t.Fatalf("packed=%v ulAADLen/ulTagBits wrong", packed)
		}
		ivOff := size + winGCMSize
		aadOff := ivOff + len(iv)
		if ivPtr != uint64(uintptr(unsafe.Pointer(&buf[ivOff]))) || !bytes.Equal(buf[ivOff:aadOff], iv) {
			t.Fatalf("packed=%v pIv does not point at the IV copy", packed)
		}
		if aadPtr != uint64(uintptr(unsafe.Pointer(&buf[aadOff]))) || !bytes.Equal(buf[aadOff:], aad) {
			t.Fatalf("packed=%v pAAD does not point at the AAD copy", packed)
		}
	}
}

// TestPackMechGCMWindowsEmptyAAD: no AAD means pAAD=NULL, ulAADLen=0.
func TestPackMechGCMWindowsEmptyAAD(t *testing.T) {
	buf := packMechGCMWindows(CKM_AES_GCM, make([]byte, 12), nil, 128, true)
	g := buf[winMechSize : winMechSize+winGCMSize]
	if binary.LittleEndian.Uint64(g[16:]) != 0 || binary.LittleEndian.Uint32(g[24:]) != 0 {
		t.Fatal("empty AAD must marshal as pAAD=NULL, ulAADLen=0")
	}
}
