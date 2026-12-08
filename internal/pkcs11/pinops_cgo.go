//go:build tpm_static && !pkcs11

package pkcs11

// #include <stdlib.h>
// #include <wolfpkcs11/pkcs11.h>
import "C"

import "runtime"

// Raw PIN primitives of the tpm_static loader for legacy.go (rc2 item 24
// B/C); see pinops.go.

// emptyPIN backs pinArg for an empty PIN (a valid pointer, length 0).
var emptyPIN [1]byte

// sealedWolfSlot reports whether slot's token is the built-in sealed module.
func (m *Module) sealedWolfSlot(slot C.CK_SLOT_ID) bool {
	id, err := m.tokenIdentity(slot)
	return err == nil && id.Model == SealedWolfModel
}

// identity is C_GetTokenInfo of the session's slot.
func (s *Session) identity() (TokenIdentity, error) { return s.m.tokenIdentity(s.slot) }

func (s *Session) loginAs(userType uintptr, pin string) CKRV {
	b := []byte(pin)
	p, n := pinArg(b)
	rv := s.m.c(func() C.CK_RV { return C.C_Login(s.handle, C.CK_USER_TYPE(userType), p, n) })
	runtime.KeepAlive(b)
	clear(b)
	return CKRV(rv)
}

func (s *Session) logoutRaw() CKRV {
	return CKRV(s.m.c(func() C.CK_RV { return C.C_Logout(s.handle) }))
}

func (s *Session) setPINRaw(oldPIN, newPIN string) CKRV {
	ob, nb := []byte(oldPIN), []byte(newPIN)
	op, on := pinArg(ob)
	np, nn := pinArg(nb)
	rv := s.m.c(func() C.CK_RV { return C.C_SetPIN(s.handle, op, on, np, nn) })
	runtime.KeepAlive(ob)
	runtime.KeepAlive(nb)
	clear(ob)
	clear(nb)
	return CKRV(rv)
}

// reopen closes the session handle and opens a new one on the same slot
// (read-write when rw), refreshing the cached token flags.
func (s *Session) reopen(rw bool) error {
	if s.handle != 0 {
		_ = s.m.c(func() C.CK_RV { return C.C_CloseSession(s.handle) })
		s.handle = 0
	}
	flags := C.CK_FLAGS(C.CKF_SERIAL_SESSION)
	if rw {
		flags |= C.CKF_RW_SESSION
	}
	var handle C.CK_SESSION_HANDLE
	if rv := s.m.c(func() C.CK_RV { return C.C_OpenSession(s.slot, flags, nil, nil, &handle) }); rv != C.CKR_OK {
		return ckErr("C_OpenSession", CKRV(rv))
	}
	s.handle = handle
	s.rw = rw
	if id, err := s.identity(); err == nil {
		s.flags = C.CK_FLAGS(id.Flags)
	}
	return nil
}

// SetObjectLabel sets CKA_LABEL of obj (C_SetAttributeValue).
func (s *Session) SetObjectLabel(obj Object, label string) error {
	tmpl := &cTemplate{}
	tmpl.addBytes(C.CKA_LABEL, []byte(label))
	defer tmpl.free()
	if rv := s.m.c(func() C.CK_RV {
		return C.C_SetAttributeValue(s.handle, C.CK_OBJECT_HANDLE(obj), tmpl.ptr(), tmpl.count())
	}); rv != C.CKR_OK {
		return ckErr("C_SetAttributeValue", CKRV(rv))
	}
	return nil
}

// DestroyObject destroys obj (C_DestroyObject).
func (s *Session) DestroyObject(obj Object) error {
	if rv := s.m.c(func() C.CK_RV { return C.C_DestroyObject(s.handle, C.CK_OBJECT_HANDLE(obj)) }); rv != C.CKR_OK {
		return ckErr("C_DestroyObject", CKRV(rv))
	}
	return nil
}
