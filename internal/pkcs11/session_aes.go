//go:build pkcs11

package pkcs11

import (
	"fmt"
	"runtime"
	"unsafe"

	"github.com/ebitengine/purego"
)

// AES secret-key + AES-GCM operations for the "tpm" seed sealer
// (internal/keyprovider/seal_pkcs11.go). Mirrored for the static cgo build in
// session_aes_cgo.go.

// OpenSiblingRW opens a second, read-write session on the same token as s.
// PKCS#11 login state is shared by all of an application's sessions on a
// token, so if s is logged in the sibling is too: no second C_Login and no
// second PIN prompt. Used to create token objects from a read-only session
// (the RSA decrypt path opens read-only). The caller closes the sibling.
func (s *Session) OpenSiblingRW() (*Session, error) {
	handle := newCKULongOut()
	rv, _, _ := purego.SyscallN(s.m.fn(idxOpenSession), s.slot,
		CKF_SERIAL_SESSION|CKF_RW_SESSION, 0, 0, uintptr(handle.ptr()))
	runtime.KeepAlive(handle)
	if rvOf(rv) != CKR_OK {
		return nil, fmt.Errorf("C_OpenSession (RW): %s", rvOf(rv))
	}
	return &Session{m: s.m, handle: handle.get(), flags: s.flags, slot: s.slot}, nil
}

// aesKeyAttrs is the C_GenerateKey template for a sealing key: a persistent,
// private, sensitive, non-extractable AES secret key usable only to
// encrypt/decrypt, labeled label. Shared shape with the cgo build.
func aesKeyAttrs(label string, bits int) []attr {
	t := func(typ uintptr) attr { return attr{typ: typ, val: []byte{0x01}} }
	return []attr{
		{typ: CKA_CLASS, val: encodeCKULong(CKO_SECRET_KEY)},
		{typ: CKA_KEY_TYPE, val: encodeCKULong(CKK_AES)},
		{typ: CKA_VALUE_LEN, val: encodeCKULong(uintptr(bits / 8))},
		t(CKA_TOKEN),
		t(CKA_PRIVATE),
		t(CKA_SENSITIVE),
		{typ: CKA_EXTRACTABLE, val: []byte{0x00}},
		t(CKA_ENCRYPT),
		t(CKA_DECRYPT),
		{typ: CKA_LABEL, val: []byte(label)},
	}
}

// GenerateAESKey creates a token AES key of bits (128, 192 or 256) via
// C_GenerateKey(CKM_AES_KEY_GEN) with the aesKeyAttrs template. The session
// must be read-write and logged in. A capability rejection (mechanism, key
// size or template attribute) wraps ErrMechanismUnsupported so the caller can
// fall back to a smaller key.
func (s *Session) GenerateAESKey(label string, bits int) (Object, error) {
	if bits != 128 && bits != 192 && bits != 256 {
		return 0, fmt.Errorf("GenerateAESKey: unsupported AES key size %d", bits)
	}
	return s.generateSecretKey(aesKeyAttrs(label, bits), bits)
}

// generateSecretKey runs C_GenerateKey(CKM_AES_KEY_GEN) with template attrs
// (tests use it to plant keys with other attributes).
func (s *Session) generateSecretKey(attrs []attr, bits int) (Object, error) {
	mech := packMechanismSimple(CKM_AES_KEY_GEN, s.packed())
	tmpl := packTemplate(attrs, s.packed())
	h := newCKULongOut()
	rv, _, _ := purego.SyscallN(s.m.fn(idxGenerateKey), s.handle,
		uintptr(mech.ptr()), uintptr(tmpl.ptr()), tmpl.count(), uintptr(h.ptr()))
	runtime.KeepAlive(mech)
	runtime.KeepAlive(tmpl)
	runtime.KeepAlive(h)
	if code := rvOf(rv); code != CKR_OK {
		if aesKeyGenUnsupported(code) {
			return 0, fmt.Errorf("C_GenerateKey(AES-%d): %s: %w", bits, code, ErrMechanismUnsupported)
		}
		return 0, fmt.Errorf("C_GenerateKey(AES-%d): %s", bits, code)
	}
	return h.get(), nil
}

// FindSecretKey returns the first AES secret-key object labeled label.
// found is false (with a nil error) when there is none. The session must be
// logged in on tokens that hide private objects.
func (s *Session) FindSecretKey(label string) (obj Object, found bool, err error) {
	tmpl := packTemplate([]attr{
		{typ: CKA_CLASS, val: encodeCKULong(CKO_SECRET_KEY)},
		{typ: CKA_KEY_TYPE, val: encodeCKULong(CKK_AES)},
		{typ: CKA_LABEL, val: []byte(label)},
	}, s.packed())
	rv, _, _ := purego.SyscallN(s.m.fn(idxFindObjectsInit), s.handle,
		uintptr(tmpl.ptr()), tmpl.count())
	runtime.KeepAlive(tmpl)
	if rvOf(rv) != CKR_OK {
		return 0, false, fmt.Errorf("C_FindObjectsInit: %s", rvOf(rv))
	}
	objs := newCKULongArr(1)
	n := newCKULongOut()
	rv, _, _ = purego.SyscallN(s.m.fn(idxFindObjects), s.handle,
		uintptr(objs.ptr()), 1, uintptr(n.ptr()))
	runtime.KeepAlive(objs)
	runtime.KeepAlive(n)
	findErr := rvOf(rv)
	rvF, _, _ := purego.SyscallN(s.m.fn(idxFindObjectsFinal), s.handle)
	if findErr != CKR_OK {
		return 0, false, fmt.Errorf("C_FindObjects: %s", findErr)
	}
	if rvOf(rvF) != CKR_OK {
		return 0, false, fmt.Errorf("C_FindObjectsFinal: %s", rvOf(rvF))
	}
	if n.get() == 0 {
		return 0, false, nil
	}
	return objs.get(0), true, nil
}

// EncryptAESGCM encrypts pt under key with CKM_AES_GCM, the caller-supplied
// iv (ulIvBits = 8*len(iv)), aad and a 128-bit tag; the result is
// ciphertext || tag. A token that lacks GCM (or rejects the parameters, at
// C_EncryptInit or lazily at C_Encrypt) yields an error wrapping
// ErrMechanismUnsupported.
func (s *Session) EncryptAESGCM(key Object, iv, aad, pt []byte) ([]byte, error) {
	if len(iv) == 0 || len(pt) == 0 {
		return nil, fmt.Errorf("EncryptAESGCM: empty IV or plaintext")
	}
	mech := packMechanismGCM(CKM_AES_GCM, iv, aad, gcmTagBits, s.packed())
	rv, _, _ := purego.SyscallN(s.m.fn(idxEncryptInit), s.handle, uintptr(mech.ptr()), key)
	runtime.KeepAlive(mech)
	if code := rvOf(rv); code != CKR_OK {
		return nil, gcmCallErr("C_EncryptInit(AES-GCM)", code)
	}
	return s.cryptOnce(idxEncrypt, "C_Encrypt", pt, len(pt)+gcmTagSize)
}

// DecryptAESGCM verifies and decrypts ct (ciphertext || 128-bit tag) under key
// with CKM_AES_GCM, iv and aad. Any tag/AAD mismatch is an error.
func (s *Session) DecryptAESGCM(key Object, iv, aad, ct []byte) ([]byte, error) {
	if len(iv) == 0 || len(ct) < gcmTagSize {
		return nil, fmt.Errorf("DecryptAESGCM: empty IV or ciphertext shorter than the tag")
	}
	mech := packMechanismGCM(CKM_AES_GCM, iv, aad, gcmTagBits, s.packed())
	rv, _, _ := purego.SyscallN(s.m.fn(idxDecryptInit), s.handle, uintptr(mech.ptr()), key)
	runtime.KeepAlive(mech)
	if code := rvOf(rv); code != CKR_OK {
		return nil, gcmCallErr("C_DecryptInit(AES-GCM)", code)
	}
	return s.cryptOnce(idxDecrypt, "C_Decrypt", ct, len(ct))
}

// cryptOnce runs a single-part C_Encrypt/C_Decrypt (same signature) into an
// output buffer of outCap bytes, which is always large enough for GCM. It
// avoids the NULL-output length query (whose GCM semantics vary between
// modules); a CKR_BUFFER_TOO_SMALL (operation still active per the spec) is
// retried once with the size the token asked for.
func (s *Session) cryptOnce(idx int, name string, in []byte, outCap int) ([]byte, error) {
	for attempt := 0; attempt < 2; attempt++ {
		out := make([]byte, max(outCap, 1))
		n := newCKULongOut()
		putCKULong(n.b, uintptr(len(out)))
		rv, _, _ := purego.SyscallN(s.m.fn(idx), s.handle,
			uintptr(unsafe.Pointer(&in[0])), uintptr(len(in)),
			uintptr(unsafe.Pointer(&out[0])), uintptr(n.ptr()))
		runtime.KeepAlive(in)
		runtime.KeepAlive(out)
		runtime.KeepAlive(n)
		code := rvOf(rv)
		if code == CKR_BUFFER_TOO_SMALL && attempt == 0 && int(n.get()) > len(out) {
			outCap = int(n.get())
			continue
		}
		if code != CKR_OK {
			return nil, gcmCallErr(name, code)
		}
		if int(n.get()) > len(out) {
			return nil, fmt.Errorf("%s: token reported %d bytes for a %d-byte buffer", name, n.get(), len(out))
		}
		return out[:n.get()], nil
	}
	return nil, fmt.Errorf("%s: %s", name, CKR_BUFFER_TOO_SMALL)
}

// gcmCallErr is the error for a failed C_{En,De}cryptInit or C_{En,De}crypt
// with CKM_AES_GCM. Some modules accept the CK_GCM_PARAMS at *Init and only
// reject them in the crypt call, so both are classified with
// aesGCMUnsupported (wrapping ErrMechanismUnsupported => the sealer suggests
// --sealer software). A tag/AAD mismatch (CKR_ENCRYPTED_DATA_INVALID) is not
// a capability error.
func gcmCallErr(name string, code CKRV) error {
	if aesGCMUnsupported(code) {
		return fmt.Errorf("%s: %s: %w", name, code, ErrMechanismUnsupported)
	}
	return fmt.Errorf("%s: %s", name, code)
}

// VerifySealingKey checks that key is an AES secret key with
// CKA_SENSITIVE=true and CKA_EXTRACTABLE=false (what GenerateAESKey makes).
// An attribute that cannot be read counts as a failure.
func (s *Session) VerifySealingKey(key Object) error {
	var vals [3][]byte
	for i, typ := range []uintptr{CKA_KEY_TYPE, CKA_SENSITIVE, CKA_EXTRACTABLE} {
		v, err := s.getAttribute(key, typ)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrWeakSecretKey, err)
		}
		vals[i] = v
	}
	return checkSealingKeyAttrs(vals[0], vals[1], vals[2])
}
