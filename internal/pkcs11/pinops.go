//go:build pkcs11

package pkcs11

import (
	"runtime"
	"unsafe"
)

// Raw PIN primitives of the purego loader for legacy.go (rc2 item 24 B/C);
// pinops_cgo.go has the same set for the tpm_static loader.

// pinBuf returns a copy of pin with a trailing NUL and a pointer to it, so an
// empty PIN is passed as a valid pointer with length 0 (wolfPKCS11 rejects a
// NULL PIN pointer in C_InitToken, C_Login and C_SetPIN even for length 0).
// The caller passes len(pin) and keeps buf alive across the call.
func pinBuf(pin string) (buf []byte, ptr uintptr) {
	buf = append([]byte(pin), 0)
	return buf, uintptr(unsafe.Pointer(&buf[0]))
}

// sealedWolfSlot reports whether slot's token is the built-in sealed module.
func (m *Module) sealedWolfSlot(slot uintptr) bool {
	id, err := m.tokenIdentity(slot)
	return err == nil && id.Model == SealedWolfModel
}

// identity is C_GetTokenInfo of the session's slot.
func (s *Session) identity() (TokenIdentity, error) { return s.m.tokenIdentity(s.slot) }

func (s *Session) loginAs(userType uintptr, pin string) CKRV {
	buf, ptr := pinBuf(pin)
	rv := s.m.call(idxLogin, s.handle, userType, ptr, uintptr(len(pin)))
	runtime.KeepAlive(buf)
	clear(buf)
	return rvOf(rv)
}

func (s *Session) logoutRaw() CKRV { return rvOf(s.m.call(idxLogout, s.handle)) }

func (s *Session) setPINRaw(oldPIN, newPIN string) CKRV {
	ob, op := pinBuf(oldPIN)
	nb, np := pinBuf(newPIN)
	rv := s.m.call(idxSetPIN, s.handle, op, uintptr(len(oldPIN)), np, uintptr(len(newPIN)))
	runtime.KeepAlive(ob)
	runtime.KeepAlive(nb)
	clear(ob)
	clear(nb)
	return rvOf(rv)
}

// reopen closes the session handle and opens a new one on the same slot
// (read-write when rw), refreshing the cached token flags.
func (s *Session) reopen(rw bool) error {
	if s.handle != 0 {
		_ = s.m.call(idxCloseSession, s.handle)
		s.handle = 0
	}
	flags := uintptr(CKF_SERIAL_SESSION)
	if rw {
		flags |= CKF_RW_SESSION
	}
	handle := newCKULongOut()
	rv := s.m.call(idxOpenSession, s.slot, flags, 0, 0, uintptr(handle.ptr()))
	runtime.KeepAlive(handle)
	if code := rvOf(rv); code != CKR_OK {
		return ckErr("C_OpenSession", code)
	}
	s.handle = handle.get()
	s.rw = rw
	if id, err := s.identity(); err == nil {
		s.flags = id.Flags
	}
	return nil
}

// SetObjectLabel sets CKA_LABEL of obj (C_SetAttributeValue).
func (s *Session) SetObjectLabel(obj Object, label string) error {
	tmpl := packTemplate([]attr{{typ: CKA_LABEL, val: []byte(label)}}, s.packed())
	rv := s.m.call(idxSetAttributeValue, s.handle, obj, uintptr(tmpl.ptr()), tmpl.count())
	runtime.KeepAlive(tmpl)
	if code := rvOf(rv); code != CKR_OK {
		return ckErr("C_SetAttributeValue", code)
	}
	return nil
}

// DestroyObject destroys obj (C_DestroyObject).
func (s *Session) DestroyObject(obj Object) error {
	if code := rvOf(s.m.call(idxDestroyObject, s.handle, obj)); code != CKR_OK {
		return ckErr("C_DestroyObject", code)
	}
	return nil
}
