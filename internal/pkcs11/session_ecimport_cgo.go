//go:build tpm_static && !pkcs11

package pkcs11

// #include <stdlib.h>
// #include <wolfpkcs11/pkcs11.h>
import "C"

import "crypto/ecdh"

// ImportECPrivateKey creates a token EC private key object (CKA_DERIVE) and
// its public key object via C_CreateObject. Mirrors the purego loader
// (session_ecimport.go), including CKA_SENSITIVE=1 / CKA_EXTRACTABLE=0 when
// not tpm (this build only links the wolfPKCS11 TPM module, so callers pass
// tpm=true and the TPM recipe is unchanged).
func (s *Session) ImportECPrivateKey(label string, id []byte, priv *ecdh.PrivateKey, tpm bool) (Object, error) {
	params, value, point, name, err := ecImportAttrs(priv)
	if err != nil {
		return 0, err
	}
	tmpl := &cTemplate{}
	tmpl.addULong(C.CKA_CLASS, C.CKO_PRIVATE_KEY)
	tmpl.addULong(C.CKA_KEY_TYPE, C.CK_ULONG(ckkEC))
	tmpl.addBool(C.CKA_TOKEN)
	tmpl.addBool(C.CKA_PRIVATE)
	tmpl.addBool(C.CK_ATTRIBUTE_TYPE(ckaDerive))
	tmpl.addBytes(C.CKA_LABEL, []byte(label))
	tmpl.addBytes(C.CK_ATTRIBUTE_TYPE(ckaECParams), params)
	tmpl.addBytes(C.CK_ATTRIBUTE_TYPE(ckaValue), value)
	clear(value)
	if !tpm {
		tmpl.addBool(C.CKA_SENSITIVE)
		tmpl.addBytes(C.CKA_EXTRACTABLE, []byte{0x00})
	}
	if len(id) > 0 {
		tmpl.addBytes(C.CKA_ID, id)
	}
	defer tmpl.free()

	var objH C.CK_OBJECT_HANDLE
	rv := s.m.c(func() C.CK_RV { return C.C_CreateObject(s.handle, tmpl.ptr(), tmpl.count(), &objH) })
	if rv != C.CKR_OK {
		return 0, ecImportError(name, rvStr(rv), rv == C.CKR_FUNCTION_NOT_SUPPORTED)
	}

	pub := &cTemplate{}
	pub.addULong(C.CKA_CLASS, C.CKO_PUBLIC_KEY)
	pub.addULong(C.CKA_KEY_TYPE, C.CK_ULONG(ckkEC))
	pub.addBool(C.CKA_TOKEN)
	pub.addBytes(C.CKA_LABEL, []byte(label))
	pub.addBytes(C.CK_ATTRIBUTE_TYPE(ckaECParams), params)
	pub.addBytes(C.CK_ATTRIBUTE_TYPE(ckaECPoint), point)
	if len(id) > 0 {
		pub.addBytes(C.CKA_ID, id)
	}
	var pubH C.CK_OBJECT_HANDLE
	_ = s.m.c(func() C.CK_RV { return C.C_CreateObject(s.handle, pub.ptr(), pub.count(), &pubH) })
	pub.free()

	return Object(objH), nil
}
