//go:build pkcs11

package pkcs11

import (
	"crypto/ecdh"
	"runtime"
)

// ImportECPrivateKey creates a token (persistent) EC private key object from
// priv (P-256/384/521) via C_CreateObject, marked CKA_DERIVE so nvolt can do
// ECDH (CKM_ECDH1_DERIVE) with it, plus the matching public key object
// (best effort, as ImportRSAPrivateKey). Token flags as for the RSA import
// (CKA_TOKEN, CKA_PRIVATE). On any token but the TPM the private key is
// explicitly CKA_SENSITIVE=1 / CKA_EXTRACTABLE=0 (not left to the token's
// defaults); tpm keeps the wolfPKCS11 TPM recipe (attributes unset: a derived
// key inherits the base key's protection there, see ecKeyPairTemplates). A
// token that does not support the curve or key import returns its error.
func (s *Session) ImportECPrivateKey(label string, id []byte, priv *ecdh.PrivateKey, tpm bool) (Object, error) {
	params, value, point, name, err := ecImportAttrs(priv)
	if err != nil {
		return 0, err
	}
	boolAttr := func(t uintptr) attr { return attr{typ: t, val: []byte{0x01}} }
	attrs := []attr{
		{typ: CKA_CLASS, val: encodeCKULong(CKO_PRIVATE_KEY)},
		{typ: CKA_KEY_TYPE, val: encodeCKULong(ckkEC)},
		boolAttr(CKA_TOKEN),
		boolAttr(CKA_PRIVATE),
		boolAttr(ckaDerive),
		{typ: CKA_LABEL, val: []byte(label)},
		{typ: ckaECParams, val: params},
		{typ: ckaValue, val: value},
	}
	if !tpm {
		attrs = append(attrs, boolAttr(CKA_SENSITIVE), attr{typ: CKA_EXTRACTABLE, val: []byte{0x00}})
	}
	if len(id) > 0 {
		attrs = append(attrs, attr{typ: CKA_ID, val: id})
	}
	tmpl := packTemplate(attrs, s.packed())
	objHandle := newCKULongOut()
	rv := s.m.call(idxCreateObject, s.handle,
		uintptr(tmpl.ptr()), tmpl.count(), uintptr(objHandle.ptr()))
	runtime.KeepAlive(tmpl)
	runtime.KeepAlive(objHandle)
	clear(value)
	if code := rvOf(rv); code != CKR_OK {
		return 0, ecImportError(name, code.String(), code == CKR_FUNCTION_NOT_SUPPORTED)
	}

	pubAttrs := []attr{
		{typ: CKA_CLASS, val: encodeCKULong(CKO_PUBLIC_KEY)},
		{typ: CKA_KEY_TYPE, val: encodeCKULong(ckkEC)},
		boolAttr(CKA_TOKEN),
		{typ: CKA_LABEL, val: []byte(label)},
		{typ: ckaECParams, val: params},
		{typ: ckaECPoint, val: point},
	}
	if len(id) > 0 {
		pubAttrs = append(pubAttrs, attr{typ: CKA_ID, val: id})
	}
	pubTmpl := packTemplate(pubAttrs, s.packed())
	pubHandle := newCKULongOut()
	_ = s.m.call(idxCreateObject, s.handle,
		uintptr(pubTmpl.ptr()), pubTmpl.count(), uintptr(pubHandle.ptr()))
	runtime.KeepAlive(pubTmpl)
	runtime.KeepAlive(pubHandle)

	return objHandle.get(), nil
}
