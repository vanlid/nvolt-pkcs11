//go:build tpm_static && !pkcs11

package pkcs11

// #include <stdlib.h>
// #include <wolfpkcs11/pkcs11.h>
import "C"

import (
	"fmt"
	"unsafe"
)

// cgo primitives for EC keys (rc2 items 19-20), mirroring session_ec.go;
// the loader-neutral logic is in ec.go.

// findTyped returns all handles of objects of class, limited to keyType
// unless anyType, optionally filtered to a CKA_ID.
func (s *Session) findTyped(class, keyType uintptr, anyType bool, id []byte) ([]Object, error) {
	tmpl := &cTemplate{}
	tmpl.addULong(C.CKA_CLASS, C.CK_ULONG(class))
	if !anyType {
		tmpl.addULong(C.CKA_KEY_TYPE, C.CK_ULONG(keyType))
	}
	if len(id) > 0 {
		tmpl.addBytes(C.CKA_ID, id)
	}
	defer tmpl.free()
	return s.findWithTemplate(tmpl)
}

// destroyObject calls C_DestroyObject.
func (s *Session) destroyObject(obj Object) error {
	if rv := s.m.c(func() C.CK_RV { return C.C_DestroyObject(s.handle, C.CK_OBJECT_HANDLE(obj)) }); rv != C.CKR_OK {
		return fmt.Errorf("C_DestroyObject: %s", rvStr(rv))
	}
	return nil
}

// addBoolVal appends a CK_BBOOL attribute with the given value.
func (t *cTemplate) addBoolVal(typ C.CK_ATTRIBUTE_TYPE, v bool) {
	b := byte(0)
	if v {
		b = 1
	}
	t.addBytes(typ, []byte{b})
}

func cTemplateOf(ts []tmplAttr) *cTemplate {
	t := &cTemplate{}
	for _, a := range ts {
		if a.isBool {
			t.addBoolVal(C.CK_ATTRIBUTE_TYPE(a.typ), a.b)
		} else {
			t.addBytes(C.CK_ATTRIBUTE_TYPE(a.typ), a.val)
		}
	}
	return t
}

// deriveECDH runs C_DeriveKey(CKM_ECDH1_DERIVE, CKD_NULL, peer) on base into
// a session CKK_GENERIC_SECRET; valueLen > 0 adds CKA_VALUE_LEN. The
// mechanism, its CK_ECDH1_DERIVE_PARAMS and the point live in C memory.
func (s *Session) deriveECDH(base Object, peer []byte, valueLen int) (Object, CKRV) {
	params := (*C.CK_ECDH1_DERIVE_PARAMS)(C.calloc(1, C.size_t(unsafe.Sizeof(C.CK_ECDH1_DERIVE_PARAMS{}))))
	defer C.free(unsafe.Pointer(params))
	pub := C.CBytes(peer)
	defer C.free(pub)
	params.kdf = C.CK_EC_KDF_TYPE(CKD_NULL)
	params.ulPublicDataLen = C.CK_ULONG(len(peer))
	params.pPublicData = C.CK_BYTE_PTR(pub)

	mech := (*C.CK_MECHANISM)(C.calloc(1, C.size_t(unsafe.Sizeof(C.CK_MECHANISM{}))))
	defer C.free(unsafe.Pointer(mech))
	mech.mechanism = C.CK_MECHANISM_TYPE(CKM_ECDH1_DERIVE)
	mech.pParameter = C.CK_VOID_PTR(unsafe.Pointer(params))
	mech.ulParameterLen = C.CK_ULONG(unsafe.Sizeof(*params))

	tmpl := &cTemplate{}
	tmpl.addULong(C.CKA_CLASS, C.CK_ULONG(CKO_SECRET_KEY))
	tmpl.addULong(C.CKA_KEY_TYPE, C.CK_ULONG(CKK_GENERIC_SECRET))
	tmpl.addBoolVal(C.CKA_TOKEN, false)
	tmpl.addBoolVal(C.CKA_PRIVATE, false)
	tmpl.addBoolVal(C.CKA_SENSITIVE, false)
	tmpl.addBoolVal(C.CKA_EXTRACTABLE, true)
	if valueLen > 0 {
		tmpl.addULong(C.CKA_VALUE_LEN, C.CK_ULONG(valueLen))
	}
	defer tmpl.free()

	var h C.CK_OBJECT_HANDLE
	rv := s.m.c(func() C.CK_RV {
		return C.C_DeriveKey(s.handle, mech, C.CK_OBJECT_HANDLE(base), tmpl.ptr(), tmpl.count(), &h)
	})
	if rv != C.CKR_OK {
		return 0, CKRV(rv)
	}
	return Object(h), CKR_OK
}

// generateECKeyPair runs C_GenerateKeyPair(CKM_EC_KEY_PAIR_GEN) with the
// ecKeyPairTemplates.
func (s *Session) generateECKeyPair(label string, id, ecParams []byte, tpm bool) (Object, Object, CKRV) {
	pubT, privT := ecKeyPairTemplates(label, id, ecParams, tpm)
	pub, priv := cTemplateOf(pubT), cTemplateOf(privT)
	defer pub.free()
	defer priv.free()
	mech := C.CK_MECHANISM{mechanism: C.CKM_EC_KEY_PAIR_GEN}
	var pubH, privH C.CK_OBJECT_HANDLE
	rv := s.m.c(func() C.CK_RV {
		return C.C_GenerateKeyPair(s.handle, &mech, pub.ptr(), pub.count(), priv.ptr(), priv.count(), &pubH, &privH)
	})
	if rv != C.CKR_OK {
		return 0, 0, CKRV(rv)
	}
	return Object(pubH), Object(privH), CKR_OK
}

// mechanismInfo calls C_GetMechanismInfo on the session's slot.
func (s *Session) mechanismInfo(mech uintptr) (MechInfo, CKRV) {
	var info C.CK_MECHANISM_INFO
	rv := s.m.c(func() C.CK_RV { return C.C_GetMechanismInfo(s.slot, C.CK_MECHANISM_TYPE(mech), &info) })
	if rv != C.CKR_OK {
		return MechInfo{}, CKRV(rv)
	}
	return MechInfo{MinKeySize: uintptr(info.ulMinKeySize), MaxKeySize: uintptr(info.ulMaxKeySize), Flags: uintptr(info.flags)}, CKR_OK
}
