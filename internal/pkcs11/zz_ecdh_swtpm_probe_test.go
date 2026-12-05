//go:build linux && pkcs11

// Throwaway item-17 probe (test/wolf-bump only): wolfPKCS11 2.2 TPM ECDH on
// swtpm. Gated by NVOLT_TEST_SWTPM; run with nvolt-t's harness:
//
//	NVOLT_SWTPM_REPO=/Users/willy/dev/work/nvolt-w \
//	  /Users/willy/dev/work/nvolt-t/scripts/swtpm-test.sh \
//	  go test -tags pkcs11 -run TestProbeSwtpmECDH -v ./internal/pkcs11/
//
// The whole test runs on one locked OS thread (this branch predates the item-16
// worker; the module's TPM context is thread-local).
package pkcs11

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"fmt"
	"os"
	"runtime"
	"testing"
	"unsafe"

	"github.com/ebitengine/purego"
)

const (
	zzCKM_EC_KEY_PAIR_GEN = 0x1040
	zzCKM_ECDH1_DERIVE    = 0x1050
	zzCKA_EC_PARAMS       = 0x180
	zzCKA_EC_POINT        = 0x181
	zzCKA_DERIVE          = 0x10C
	zzCKA_VALUE           = 0x11
	zzCKK_GENERIC_SECRET  = 0x10
	zzCKD_NULL            = 1
	zzIdxDeriveKey        = 62
)

// zzECDHParams is CK_ECDH1_DERIVE_PARAMS on LP64 unix (natural layout, 40 bytes).
type zzECDHParams struct {
	Kdf       uintptr
	SharedLen uintptr
	Shared    unsafe.Pointer
	PubLen    uintptr
	Pub       unsafe.Pointer
}

func zzDERPoint(p []byte) []byte {
	if len(p) > 2 && p[0] == 0x04 && int(p[1]) == len(p)-2 {
		return p[2:]
	}
	if len(p) > 3 && p[0] == 0x04 && p[1] == 0x81 {
		return p[3:]
	}
	return p
}

// zzRawValue is the size query of C_GetAttributeValue(CKA_VALUE): rv and ulValueLen.
func zzRawValue(s *Session, obj uintptr) (CKRV, uintptr) {
	tmpl := packTemplate([]attr{{typ: zzCKA_VALUE}}, false)
	rv, _, _ := purego.SyscallN(s.m.fn(idxGetAttributeValue), s.handle, obj, uintptr(tmpl.ptr()), 1)
	runtime.KeepAlive(tmpl)
	return rvOf(rv), tmpl.valueLen(0)
}

func zzCurve(t *testing.T, s *Session, name string, oid []byte, curve ecdh.Curve, id byte, size, rounds int) {
	control := curve == nil
	_, _ = s.DeleteKeyByID([]byte{id})
	t1 := []byte{1}
	t0 := []byte{0}
	label := []byte("probe-" + name)
	pubT := packTemplate([]attr{
		{typ: zzCKA_EC_PARAMS, val: oid},
		{typ: CKA_TOKEN, val: t1},
		{typ: CKA_LABEL, val: label},
		{typ: CKA_ID, val: []byte{id}},
	}, false)
	privT := packTemplate([]attr{
		{typ: CKA_TOKEN, val: t1},
		{typ: CKA_PRIVATE, val: t1},
		{typ: zzCKA_DERIVE, val: t1},
		{typ: CKA_SIGN, val: t0},
		{typ: CKA_SENSITIVE, val: t0},
		{typ: CKA_EXTRACTABLE, val: t1},
		{typ: CKA_LABEL, val: label},
		{typ: CKA_ID, val: []byte{id}},
	}, false)
	mech := packMechanismSimple(zzCKM_EC_KEY_PAIR_GEN, false)
	ph, vh := newCKULongOut(), newCKULongOut()
	rv, _, _ := purego.SyscallN(s.m.fn(idxGenerateKeyPair), s.handle, uintptr(mech.ptr()),
		uintptr(pubT.ptr()), pubT.count(), uintptr(privT.ptr()), privT.count(),
		uintptr(ph.ptr()), uintptr(vh.ptr()))
	runtime.KeepAlive(mech)
	runtime.KeepAlive(pubT)
	runtime.KeepAlive(privT)
	if rvOf(rv) != CKR_OK {
		t.Errorf("%s: C_GenerateKeyPair: %s", name, rvOf(rv))
		return
	}
	defer func() { _, _ = s.DeleteKeyByID([]byte{id}) }()

	// Safety: the private key's scalar is not readable (TPM key, not a
	// software fallback), even with SENSITIVE=FALSE / EXTRACTABLE=TRUE.
	rvv, n := zzRawValue(s, vh.get())
	t.Logf("%s: private CKA_VALUE: rv=%s len=%d", name, rvv, n)
	if rvv == CKR_OK && n > 0 {
		t.Errorf("%s: SAFETY: CKA_VALUE of the private key has %d bytes (software key?)", name, n)
	}
	if control {
		return
	}

	pointDER, err := s.getAttribute(ph.get(), zzCKA_EC_POINT)
	if err != nil {
		t.Errorf("%s: EC_POINT: %v", name, err)
		return
	}
	tokenPub, err := curve.NewPublicKey(zzDERPoint(pointDER))
	if err != nil {
		t.Errorf("%s: token point: %v", name, err)
		return
	}

	derive := func(pubData []byte) ([]byte, error) {
		p := &zzECDHParams{Kdf: zzCKD_NULL, PubLen: uintptr(len(pubData)), Pub: unsafe.Pointer(&pubData[0])}
		dm := &ckMech{m: CK_MECHANISM{Mechanism: zzCKM_ECDH1_DERIVE, Param: unsafe.Pointer(p), ParamLen: unsafe.Sizeof(*p)}}
		tmpl := packTemplate([]attr{
			{typ: CKA_CLASS, val: encodeCKULong(CKO_SECRET_KEY)},
			{typ: CKA_KEY_TYPE, val: encodeCKULong(zzCKK_GENERIC_SECRET)},
			{typ: CKA_TOKEN, val: t0},
			{typ: CKA_PRIVATE, val: t0},
			{typ: CKA_SENSITIVE, val: t0},
			{typ: CKA_EXTRACTABLE, val: t1},
		}, false)
		kh := newCKULongOut()
		rv, _, _ := purego.SyscallN(s.m.fn(zzIdxDeriveKey), s.handle, uintptr(dm.ptr()), vh.get(),
			uintptr(tmpl.ptr()), tmpl.count(), uintptr(kh.ptr()))
		runtime.KeepAlive(dm)
		runtime.KeepAlive(p)
		runtime.KeepAlive(pubData)
		runtime.KeepAlive(tmpl)
		if rvOf(rv) != CKR_OK {
			return nil, fmt.Errorf("C_DeriveKey: %s", rvOf(rv))
		}
		defer purego.SyscallN(s.m.fn(idxDestroyObject), s.handle, kh.get())
		z, err := s.getAttribute(kh.get(), zzCKA_VALUE)
		if err != nil {
			return nil, err
		}
		if len(z) < size {
			z = append(make([]byte, size-len(z)), z...)
		}
		return z, nil
	}

	fails, mismatch := 0, 0
	for i := 0; i < rounds; i++ {
		eph, _ := curve.GenerateKey(rand.Reader)
		want, _ := eph.ECDH(tokenPub)
		peer := eph.PublicKey().Bytes() // uncompressed point
		if i%2 == 1 {                   // DER OCTET STRING-wrapped variant
			peer = append([]byte{0x04, byte(len(peer))}, peer...)
		}
		got, err := derive(peer)
		if err != nil {
			fails++
			t.Logf("%s round %d: %v", name, i, err)
			continue
		}
		if !bytes.Equal(got, want) {
			mismatch++
			t.Logf("%s round %d: Z mismatch: token %x, software %x", name, i, got, want)
		}
	}
	t.Logf("PROBE %s ECDH: %d rounds, %d failed, %d mismatched (Z = %d bytes, raw X)", name, rounds, fails, mismatch, size)
	if fails+mismatch > 0 {
		t.Errorf("%s: %d failures, %d mismatches", name, fails, mismatch)
	}
}

func TestProbeSwtpmECDH(t *testing.T) {
	if os.Getenv("NVOLT_TEST_SWTPM") == "" {
		t.Skip("set NVOLT_TEST_SWTPM (nvolt-t scripts/swtpm-test.sh)")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	path, pin := os.Getenv("NVOLT_SWTPM_MODULE"), os.Getenv("NVOLT_SWTPM_PIN")
	toks, err := ListTokensAndKeys(path)
	if err != nil || len(toks) == 0 {
		t.Fatalf("ListTokensAndKeys: %v (%d)", err, len(toks))
	}
	label := toks[0].Label
	t.Logf("token %q", label)
	m, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if _, err := m.EnsureTokenInitialized(label, pin, nil); err != nil {
		t.Fatal(err)
	}
	s, err := m.OpenSessionRW(label)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Login(pin); err != nil {
		t.Fatal(err)
	}
	zzCurve(t, s, "P-256", []byte{0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07}, ecdh.P256(), 0x20, 32, 20)
	zzCurve(t, s, "P-384", []byte{0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22}, ecdh.P384(), 0x21, 48, 20)
	// Controls: curves a TPM does not support, so wolfPKCS11 falls back to a
	// software key (EcGenerateTpmKey on TPM_RC_CURVE); its CKA_VALUE should be
	// readable with this template, unlike the TPM keys above.
	zzCurve(t, s, "secp256k1(control)", []byte{0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x0A}, nil, 0x22, 32, 0)
	zzCurve(t, s, "brainpoolP256r1(control)", []byte{0x06, 0x09, 0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07}, nil, 0x23, 32, 0)
	zzCurve(t, s, "P-521(control?)", []byte{0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x23}, nil, 0x24, 66, 0)
	// Control: an imported (C_CreateObject) P-256 private key with a known
	// scalar, session object, SENSITIVE=FALSE/EXTRACTABLE=TRUE: what does
	// CKA_VALUE report when the module does hold d?
	priv, _ := ecdh.P256().GenerateKey(rand.Reader)
	d := priv.Bytes()
	tmpl := packTemplate([]attr{
		{typ: CKA_CLASS, val: encodeCKULong(3)}, // CKO_PRIVATE_KEY
		{typ: CKA_KEY_TYPE, val: encodeCKULong(3)}, // CKK_EC
		{typ: zzCKA_EC_PARAMS, val: []byte{0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07}},
		{typ: zzCKA_VALUE, val: d},
		{typ: CKA_TOKEN, val: []byte{0}},
		{typ: CKA_PRIVATE, val: []byte{1}},
		{typ: zzCKA_DERIVE, val: []byte{1}},
		{typ: CKA_SENSITIVE, val: []byte{0}},
		{typ: CKA_EXTRACTABLE, val: []byte{1}},
	}, false)
	oh := newCKULongOut()
	rv, _, _ := purego.SyscallN(s.m.fn(idxCreateObject), s.handle, uintptr(tmpl.ptr()), tmpl.count(), uintptr(oh.ptr()))
	runtime.KeepAlive(tmpl)
	if rvOf(rv) != CKR_OK {
		t.Logf("import control: C_CreateObject: %s", rvOf(rv))
	} else {
		rvv, n := zzRawValue(s, oh.get())
		v, err := s.getAttribute(oh.get(), zzCKA_VALUE)
		t.Logf("import control (software-held d): CKA_VALUE rv=%s len=%d equal-to-d=%v err=%v", rvv, n, bytes.Equal(v, d), err)
		purego.SyscallN(s.m.fn(idxDestroyObject), s.handle, oh.get())
	}
}
