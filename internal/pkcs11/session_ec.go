//go:build pkcs11

package pkcs11

import (
	"fmt"
	"runtime"
	"unsafe"
)

// purego primitives for EC keys (rc2 items 19-20). The loader-neutral logic
// (discovery, ECDH with cleanup, keygen self-check) is in ec.go; the static
// cgo build has the same primitives in session_ec_cgo.go.

// findTyped returns all handles of objects of class, limited to keyType
// unless anyType, optionally filtered to a CKA_ID.
func (s *Session) findTyped(class, keyType uintptr, anyType bool, id []byte) ([]Object, error) {
	return s.findObjectsTmpl(class, keyType, anyType, id)
}

// destroyObject calls C_DestroyObject.
func (s *Session) destroyObject(obj Object) error {
	if rv := rvOf(s.m.call(idxDestroyObject, s.handle, obj)); rv != CKR_OK {
		return fmt.Errorf("C_DestroyObject: %s", rv)
	}
	return nil
}

// boolAttr is a CK_BBOOL attribute.
func boolAttr(t uintptr, v bool) attr {
	if v {
		return attr{typ: t, val: []byte{0x01}}
	}
	return attr{typ: t, val: []byte{0x00}}
}

// deriveECDH runs C_DeriveKey(CKM_ECDH1_DERIVE, CKD_NULL, peer) on base into
// a session CKK_GENERIC_SECRET (see derivedSecretAttrs) and returns its
// handle. valueLen > 0 adds CKA_VALUE_LEN (only for modules that require it).
func (s *Session) deriveECDH(base Object, peer []byte, valueLen int) (Object, CKRV) {
	mech := packMechanismECDH(CKM_ECDH1_DERIVE, CKD_NULL, peer, s.packed())
	attrs := []attr{
		{typ: CKA_CLASS, val: encodeCKULong(CKO_SECRET_KEY)},
		{typ: CKA_KEY_TYPE, val: encodeCKULong(CKK_GENERIC_SECRET)},
		boolAttr(CKA_TOKEN, false),
		boolAttr(CKA_PRIVATE, false),
		boolAttr(CKA_SENSITIVE, false),
		boolAttr(CKA_EXTRACTABLE, true),
	}
	if valueLen > 0 {
		attrs = append(attrs, attr{typ: CKA_VALUE_LEN, val: encodeCKULong(uintptr(valueLen))})
	}
	tmpl := packTemplate(attrs, s.packed())
	h := newCKULongOut()
	rv := s.m.call(idxDeriveKey, s.handle, uintptr(mech.ptr()), base,
		uintptr(tmpl.ptr()), tmpl.count(), uintptr(h.ptr()))
	runtime.KeepAlive(mech)
	runtime.KeepAlive(tmpl)
	runtime.KeepAlive(h)
	if code := rvOf(rv); code != CKR_OK {
		return 0, code
	}
	return h.get(), CKR_OK
}

// generateECKeyPair runs C_GenerateKeyPair(CKM_EC_KEY_PAIR_GEN) for the
// curve given by ecParams with the templates of ecKeyPairTemplates.
func (s *Session) generateECKeyPair(label string, id, ecParams []byte, tpm bool) (Object, Object, CKRV) {
	pubT, privT := ecKeyPairTemplates(label, id, ecParams, tpm)
	toAttrs := func(ts []tmplAttr) []attr {
		out := make([]attr, len(ts))
		for i, t := range ts {
			if t.isBool {
				out[i] = boolAttr(t.typ, t.b)
			} else {
				out[i] = attr{typ: t.typ, val: t.val}
			}
		}
		return out
	}
	mech := packMechanismSimple(CKM_EC_KEY_PAIR_GEN, s.packed())
	pub := packTemplate(toAttrs(pubT), s.packed())
	priv := packTemplate(toAttrs(privT), s.packed())
	ph, sh := newCKULongOut(), newCKULongOut()
	rv := s.m.call(idxGenerateKeyPair, s.handle, uintptr(mech.ptr()),
		uintptr(pub.ptr()), pub.count(), uintptr(priv.ptr()), priv.count(),
		uintptr(ph.ptr()), uintptr(sh.ptr()))
	runtime.KeepAlive(mech)
	runtime.KeepAlive(pub)
	runtime.KeepAlive(priv)
	runtime.KeepAlive(ph)
	runtime.KeepAlive(sh)
	if code := rvOf(rv); code != CKR_OK {
		return 0, 0, code
	}
	return ph.get(), sh.get(), CKR_OK
}

// mechanismInfo calls C_GetMechanismInfo on the session's slot.
// CK_MECHANISM_INFO is three CK_ULONGs (min/max key size, flags), the same
// under pack(1) and natural alignment.
func (s *Session) mechanismInfo(mech uintptr) (MechInfo, CKRV) {
	buf := make([]byte, 3*ckULongSize)
	rv := rvOf(s.m.call(idxGetMechanismInfo, s.slot, mech, uintptr(unsafe.Pointer(&buf[0]))))
	runtime.KeepAlive(buf)
	if rv != CKR_OK {
		return MechInfo{}, rv
	}
	return MechInfo{
		MinKeySize: getCKULong(buf[0:]),
		MaxKeySize: getCKULong(buf[ckULongSize:]),
		Flags:      getCKULong(buf[2*ckULongSize:]),
	}, CKR_OK
}
