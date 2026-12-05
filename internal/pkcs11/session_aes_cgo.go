//go:build tpm_static && !pkcs11

package pkcs11

// #include <stdlib.h>
// #include <string.h>
// #include <wolfpkcs11/pkcs11.h>
import "C"

import (
	"fmt"
	"runtime"
	"unsafe"
)

// AES secret-key + AES-GCM operations for the static (cgo, wolfPKCS11) build,
// mirroring session_aes.go so internal/keyprovider/seal_pkcs11.go compiles
// unchanged under either loader tag. Mechanism/attribute values come from the
// Go constants in types.go (cast to C types) rather than the C macros, so the
// two builds cannot drift.

// OpenSiblingRW opens a second, read-write session on the same token as s; it
// shares s's login state (no second C_Login / PIN prompt). See session_aes.go.
func (s *Session) OpenSiblingRW() (*Session, error) {
	var handle C.CK_SESSION_HANDLE
	rv := s.m.c(func() C.CK_RV {
		return C.C_OpenSession(s.slot, C.CKF_SERIAL_SESSION|C.CKF_RW_SESSION, nil, nil, &handle)
	})
	if rv != C.CKR_OK {
		return nil, fmt.Errorf("C_OpenSession (RW): %s", rvStr(rv))
	}
	return &Session{m: s.m, handle: handle, flags: s.flags, slot: s.slot,
		ctxPIN: append([]byte(nil), s.ctxPIN...), ctxProtected: s.ctxProtected, rw: true}, nil
}

// GenerateAESKey creates a persistent, private, sensitive, non-extractable
// token AES key (encrypt/decrypt only) via C_GenerateKey(CKM_AES_KEY_GEN).
// Capability rejections wrap ErrMechanismUnsupported. See session_aes.go.
func (s *Session) GenerateAESKey(label string, bits int) (Object, error) {
	if bits != 128 && bits != 192 && bits != 256 {
		return 0, fmt.Errorf("GenerateAESKey: unsupported AES key size %d", bits)
	}
	tmpl := &cTemplate{}
	tmpl.addULong(C.CK_ATTRIBUTE_TYPE(CKA_CLASS), C.CK_ULONG(CKO_SECRET_KEY))
	tmpl.addULong(C.CK_ATTRIBUTE_TYPE(CKA_KEY_TYPE), C.CK_ULONG(CKK_AES))
	tmpl.addULong(C.CK_ATTRIBUTE_TYPE(CKA_VALUE_LEN), C.CK_ULONG(bits/8))
	tmpl.addBool(C.CK_ATTRIBUTE_TYPE(CKA_TOKEN))
	tmpl.addBool(C.CK_ATTRIBUTE_TYPE(CKA_PRIVATE))
	tmpl.addBool(C.CK_ATTRIBUTE_TYPE(CKA_SENSITIVE))
	tmpl.addBytes(C.CK_ATTRIBUTE_TYPE(CKA_EXTRACTABLE), []byte{0x00})
	tmpl.addBool(C.CK_ATTRIBUTE_TYPE(CKA_ENCRYPT))
	tmpl.addBool(C.CK_ATTRIBUTE_TYPE(CKA_DECRYPT))
	tmpl.addBytes(C.CK_ATTRIBUTE_TYPE(CKA_LABEL), []byte(label))
	defer tmpl.free()

	mech := (*C.CK_MECHANISM)(C.calloc(1, C.size_t(unsafe.Sizeof(C.CK_MECHANISM{}))))
	defer C.free(unsafe.Pointer(mech))
	mech.mechanism = C.CK_MECHANISM_TYPE(CKM_AES_KEY_GEN)

	var h C.CK_OBJECT_HANDLE
	rv := s.m.c(func() C.CK_RV { return C.C_GenerateKey(s.handle, mech, tmpl.ptr(), tmpl.count(), &h) })
	if rv != C.CKR_OK {
		if aesKeyGenUnsupported(CKRV(rv)) {
			return 0, fmt.Errorf("C_GenerateKey(AES-%d): %s: %w", bits, rvStr(rv), ErrMechanismUnsupported)
		}
		return 0, fmt.Errorf("C_GenerateKey(AES-%d): %s", bits, rvStr(rv))
	}
	return Object(h), nil
}

// FindSecretKey returns the first AES secret-key object labeled label;
// found=false (nil error) when there is none.
func (s *Session) FindSecretKey(label string) (obj Object, found bool, err error) {
	tmpl := &cTemplate{}
	tmpl.addULong(C.CK_ATTRIBUTE_TYPE(CKA_CLASS), C.CK_ULONG(CKO_SECRET_KEY))
	tmpl.addULong(C.CK_ATTRIBUTE_TYPE(CKA_KEY_TYPE), C.CK_ULONG(CKK_AES))
	tmpl.addBytes(C.CK_ATTRIBUTE_TYPE(CKA_LABEL), []byte(label))
	defer tmpl.free()
	if rv := s.m.c(func() C.CK_RV { return C.C_FindObjectsInit(s.handle, tmpl.ptr(), tmpl.count()) }); rv != C.CKR_OK {
		return 0, false, fmt.Errorf("C_FindObjectsInit: %s", rvStr(rv))
	}
	var h C.CK_OBJECT_HANDLE
	var n C.CK_ULONG
	findRV := s.m.c(func() C.CK_RV { return C.C_FindObjects(s.handle, &h, 1, &n) })
	finalRV := s.m.c(func() C.CK_RV { return C.C_FindObjectsFinal(s.handle) })
	if findRV != C.CKR_OK {
		return 0, false, fmt.Errorf("C_FindObjects: %s", rvStr(findRV))
	}
	if finalRV != C.CKR_OK {
		return 0, false, fmt.Errorf("C_FindObjectsFinal: %s", rvStr(finalRV))
	}
	if n == 0 {
		return 0, false, nil
	}
	return Object(h), true, nil
}

// gcmMech is a CK_MECHANISM + CK_GCM_PARAMS with IV and AAD, all in C memory
// (cgo forbids passing C a Go pointer to memory that holds Go pointers).
type gcmMech struct {
	mech  *C.CK_MECHANISM
	frees []unsafe.Pointer
}

func newGCMMech(iv, aad []byte) *gcmMech {
	g := &gcmMech{}
	params := (*C.CK_GCM_PARAMS)(C.calloc(1, C.size_t(unsafe.Sizeof(C.CK_GCM_PARAMS{}))))
	g.frees = append(g.frees, unsafe.Pointer(params))
	if len(iv) > 0 {
		p := C.CBytes(iv)
		g.frees = append(g.frees, p)
		params.pIv = C.CK_BYTE_PTR(p)
	}
	params.ulIvLen = C.CK_ULONG(len(iv))
	params.ulIvBits = C.CK_ULONG(len(iv) * 8)
	if len(aad) > 0 {
		p := C.CBytes(aad)
		g.frees = append(g.frees, p)
		params.pAAD = C.CK_BYTE_PTR(p)
	}
	params.ulAADLen = C.CK_ULONG(len(aad))
	params.ulTagBits = C.CK_ULONG(gcmTagBits)

	g.mech = (*C.CK_MECHANISM)(C.calloc(1, C.size_t(unsafe.Sizeof(C.CK_MECHANISM{}))))
	g.frees = append(g.frees, unsafe.Pointer(g.mech))
	g.mech.mechanism = C.CK_MECHANISM_TYPE(CKM_AES_GCM)
	g.mech.pParameter = C.CK_VOID_PTR(unsafe.Pointer(params))
	g.mech.ulParameterLen = C.CK_ULONG(unsafe.Sizeof(*params))
	return g
}

func (g *gcmMech) free() {
	for _, p := range g.frees {
		C.free(p)
	}
}

// EncryptAESGCM encrypts pt under key with CKM_AES_GCM (caller IV, aad,
// 128-bit tag), returning ciphertext || tag. See session_aes.go.
func (s *Session) EncryptAESGCM(key Object, iv, aad, pt []byte) ([]byte, error) {
	if len(iv) == 0 || len(pt) == 0 {
		return nil, fmt.Errorf("EncryptAESGCM: empty IV or plaintext")
	}
	g := newGCMMech(iv, aad)
	defer g.free()
	if rv := s.m.c(func() C.CK_RV { return C.C_EncryptInit(s.handle, g.mech, C.CK_OBJECT_HANDLE(key)) }); rv != C.CKR_OK {
		return nil, gcmCallErr("C_EncryptInit(AES-GCM)", CKRV(rv))
	}
	return s.cryptOnce(true, pt, len(pt)+gcmTagSize)
}

// DecryptAESGCM verifies and decrypts ct (ciphertext || 128-bit tag).
func (s *Session) DecryptAESGCM(key Object, iv, aad, ct []byte) ([]byte, error) {
	if len(iv) == 0 || len(ct) < gcmTagSize {
		return nil, fmt.Errorf("DecryptAESGCM: empty IV or ciphertext shorter than the tag")
	}
	g := newGCMMech(iv, aad)
	defer g.free()
	if rv := s.m.c(func() C.CK_RV { return C.C_DecryptInit(s.handle, g.mech, C.CK_OBJECT_HANDLE(key)) }); rv != C.CKR_OK {
		return nil, gcmCallErr("C_DecryptInit(AES-GCM)", CKRV(rv))
	}
	return s.cryptOnce(false, ct, len(ct))
}

// cryptOnce runs a single-part C_Encrypt (encrypt=true) or C_Decrypt into an
// outCap-byte C buffer, retrying once on CKR_BUFFER_TOO_SMALL. See
// session_aes.go for why the NULL-output length query is avoided.
func (s *Session) cryptOnce(encrypt bool, in []byte, outCap int) ([]byte, error) {
	name := "C_Decrypt"
	if encrypt {
		name = "C_Encrypt"
	}
	cin := C.CBytes(in)
	defer func() {
		C.memset(cin, 0, C.size_t(len(in)))
		C.free(cin)
	}()
	for attempt := 0; attempt < 2; attempt++ {
		if outCap < 1 {
			outCap = 1
		}
		out := C.malloc(C.size_t(outCap))
		n := C.CK_ULONG(outCap)
		var rv C.CK_RV
		if encrypt {
			rv = s.m.c(func() C.CK_RV {
				return C.C_Encrypt(s.handle, C.CK_BYTE_PTR(cin), C.CK_ULONG(len(in)), C.CK_BYTE_PTR(out), &n)
			})
		} else {
			rv = s.m.c(func() C.CK_RV {
				return C.C_Decrypt(s.handle, C.CK_BYTE_PTR(cin), C.CK_ULONG(len(in)), C.CK_BYTE_PTR(out), &n)
			})
		}
		if CKRV(rv) == CKR_BUFFER_TOO_SMALL && attempt == 0 && int(n) > outCap {
			C.free(out)
			outCap = int(n)
			continue
		}
		if rv != C.CKR_OK {
			C.free(out)
			return nil, gcmCallErr(name, CKRV(rv))
		}
		if int(n) > outCap {
			C.free(out)
			return nil, fmt.Errorf("%s: token reported %d bytes for a %d-byte buffer", name, int(n), outCap)
		}
		res := C.GoBytes(out, C.int(n))
		// The plaintext seed passed through this buffer: wipe before freeing.
		C.memset(out, 0, C.size_t(outCap))
		C.free(out)
		runtime.KeepAlive(in)
		return res, nil
	}
	return nil, fmt.Errorf("%s: %s", name, CKR_BUFFER_TOO_SMALL)
}

// gcmCallErr classifies a failed CKM_AES_GCM *Init or crypt call; some
// modules reject the GCM parameters only at C_Encrypt/C_Decrypt. See
// session_aes.go.
func gcmCallErr(name string, code CKRV) error {
	if aesGCMUnsupported(code) {
		return fmt.Errorf("%s: %s: %w", name, code, ErrMechanismUnsupported)
	}
	return fmt.Errorf("%s: %s", name, code)
}

// VerifySealingKey checks that key is an AES secret key with
// CKA_SENSITIVE=true and CKA_EXTRACTABLE=false. See session_aes.go.
func (s *Session) VerifySealingKey(key Object) error {
	var vals [3][]byte
	for i, typ := range []uintptr{CKA_KEY_TYPE, CKA_SENSITIVE, CKA_EXTRACTABLE} {
		v, err := s.getAttribute(C.CK_OBJECT_HANDLE(key), C.CK_ATTRIBUTE_TYPE(typ))
		if err != nil {
			return fmt.Errorf("%w: %w", ErrWeakSecretKey, err)
		}
		vals[i] = v
	}
	return checkSealingKeyAttrs(vals[0], vals[1], vals[2])
}
