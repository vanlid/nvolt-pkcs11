//go:build pkcs11

package pkcs11

import (
	"encoding/binary"
	"testing"
	"unsafe"
)

// wolfPKCS11 >= 2.2 compiles its Cryptoki structs with #pragma pack(1) on
// Windows (PR #209; WOLFPKCS11_NO_PACKED_STRUCTS restores the old natural
// layout). Its CK_FUNCTION_LIST then puts the first function pointer right
// after the 2-byte CK_VERSION, at offset 2, the same layout OpenSC uses.
// detectHeaderOffset must report 2 for such a list, and mechPacked(2) must
// select the pack(1) marshaling, or every CK_ATTRIBUTE/CK_MECHANISM handed to
// the 2.2 module is misread. wolfPKCS11 2.1 (natural, offset 8) is covered by
// detect_offset_test.go.

// newFakeFnListPacked lays out a pack(1) CK_FUNCTION_LIST in a byte buffer:
// 2-byte version, then the pointer array at offset 2 (unaligned).
func newFakeFnListPacked(init, fin, gfl uint64) []byte {
	buf := make([]byte, 2+80*8)
	buf[0], buf[1] = 3, 2 // CK_VERSION 3.2, as wolfPKCS11 2.2 reports
	put := func(idx int, p uint64) { binary.LittleEndian.PutUint64(buf[2+idx*8:], p) }
	put(idxInitialize, init)
	put(idxFinalize, fin)
	put(idxGetFunctionList, gfl)
	return buf
}

// Windows x64 DLLs load high (ASLR, 0x7FFx'xxxxxxxx), which is what makes the
// natural offset read non-canonical garbage for a packed list.
const (
	winInit = 0x00007FFA12341000
	winFin  = 0x00007FFA12342000
	winGFL  = 0x00007FFA12344000
)

func TestDetectHeaderOffsetPackedExactMatch(t *testing.T) {
	l := newFakeFnListPacked(winInit, winFin, winGFL)
	off, err := detectHeaderOffset(unsafe.Pointer(&l[0]), uintptr(winGFL))
	if err != nil || off != 2 {
		t.Fatalf("packed exact match: got off=%d err=%v, want 2, nil", off, err)
	}
	if !mechPacked(off) {
		t.Fatalf("mechPacked(%d) = false, want true (pack(1) marshaling)", off)
	}
}

func TestDetectHeaderOffsetPackedProxyFallback(t *testing.T) {
	l := newFakeFnListPacked(winInit, winFin, winGFL)
	off, err := detectHeaderOffset(unsafe.Pointer(&l[0]), uintptr(0x00007FFA00010000))
	if err != nil || off != 2 {
		t.Fatalf("packed proxy fallback: got off=%d err=%v, want 2, nil", off, err)
	}
	if !mechPacked(off) {
		t.Fatalf("mechPacked(%d) = false, want true", off)
	}
}
