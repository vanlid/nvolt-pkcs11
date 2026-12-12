//go:build tpm_static && !pkcs11

package pkcs11

// #include <wolfpkcs11/pkcs11.h>
// #include <wolfpkcs11/version.h>
import "C"

import (
	"fmt"
	"sync"
	"unsafe"

	"github.com/iluxav/nvolt/internal/testguard"
)

// wolfPKCS11 is linked in as a single process-global library, so C_Initialize /
// C_Finalize act process-wide — not per-Module. Reference-count live Modules so
// the library is initialized on the first Module and finalized only when the
// last one closes. This keeps two concurrently-live Modules of the built-in
// provider correct (e.g. a migrate flow decrypting with the old key while
// encrypting with the new one): closing one no longer tears the library out
// from under the other. The mutex also makes initialize/Close race-free.
//
// All calls into the linked-in library run on ONE thread worker (see
// worker.go), shared by every Module because the library is process-global:
// the embedded wolfTPM keeps its active TPM context thread-local, so a call on
// any other OS thread would find no TPM context. openCount counts live Modules;
// the worker starts with the first Open and stops when the last Module closes.
var (
	initMu    sync.Mutex
	initCount int
	openCount int
	cgoWorker *threadWorker
)

// c runs one call into the library on the shared worker thread and returns
// its CK_RV. A call on a closed Module (or after the worker stopped) returns
// CKR_CRYPTOKI_NOT_INITIALIZED instead of reaching the library.
func (m *Module) c(f func() C.CK_RV) C.CK_RV {
	if m == nil || m.w == nil {
		return C.CKR_CRYPTOKI_NOT_INITIALIZED
	}
	rv := C.CK_RV(C.CKR_CRYPTOKI_NOT_INITIALIZED)
	_ = m.w.do(func() { rv = f() })
	return rv
}

// Module is an opened PKCS#11 provider in the statically-linked build. Unlike
// the purego loader there is no dlopen handle: wolfPKCS11 is linked into the
// binary, so the only state is the function list resolved from the linked-in
// C_GetFunctionList and whether C_Initialize has been called.
type Module struct {
	// fnList is the raw CK_FUNCTION_LIST_PTR returned by C_GetFunctionList,
	// kept as unsafe.Pointer for parity with the purego loader's Module.
	fnList unsafe.Pointer

	// initialized records whether this Module contributed to the global
	// init refcount, so Close decrements exactly once.
	initialized bool

	// w is the shared library worker (cgoWorker) this Module dispatches its
	// calls to; nil once closed.
	w *threadWorker

	// storeUnlock releases the token store lock held from Open to Close.
	storeUnlock func()
}

// staticWolfVersion is the linked wolfPKCS11's version, from its headers.
var staticWolfVersion = wolfVersion{
	major: int((C.LIBWOLFPKCS11_VERSION_HEX >> 24) & 0xff),
	minor: int((C.LIBWOLFPKCS11_VERSION_HEX >> 16) & 0xff),
}

// Open ignores the path (the module is linked in) and resolves the function
// list from the statically-linked C_GetFunctionList. No dlopen, so this works
// in a fully-static binary. C_Initialize is intentionally NOT called here: that
// (and the TPM it needs) is a later concern; Open only proves the module is
// reachable and hands back a usable function list.
func Open(_ string) (*Module, error) {
	// Test binaries only with NVOLT_TEST_BUILTIN_MODULE=1 (swtpm scripts):
	// the linked-in module reaches the real TPM (internal/testguard).
	if err := testguard.BuiltinModuleError(); err != nil {
		return nil, err
	}
	initMu.Lock()
	defer initMu.Unlock()
	// The linked-in library is nvolt's own wolfPKCS11 build: back up a
	// 2.1-era token store once before a >= 2.2 library first touches it
	// (tokenstore.go). Fails closed.
	if err := prepareWolfTokenStore(staticWolfVersion); err != nil {
		return nil, err
	}
	// One pqvolt process at a time on the token store (review 3; see
	// loader.go), held until Close.
	unlock, err := lockTokenStoreSession()
	if err != nil {
		return nil, err
	}
	if cgoWorker == nil {
		cgoWorker = newThreadWorker()
	}
	m := &Module{w: cgoWorker, storeUnlock: unlock}
	var list C.CK_FUNCTION_LIST_PTR
	rv := m.c(func() C.CK_RV { return C.C_GetFunctionList(&list) })
	if rv != C.CKR_OK || list == nil {
		if openCount == 0 {
			cgoWorker.stop()
			cgoWorker = nil
		}
		unlock()
		if rv != C.CKR_OK {
			return nil, cryptokiCallError("C_GetFunctionList", CKRV(rv))
		}
		return nil, fmt.Errorf("C_GetFunctionList returned a nil function list")
	}
	m.fnList = unsafe.Pointer(list)
	openCount++
	return m, nil
}

// initialize calls the process-global C_Initialize once, when the first live
// Module needs it, and joins the init refcount. A NULL pInitArgs is passed for
// parity with the purego loader (no OS-locking args). CKR_CRYPTOKI_ALREADY_
// INITIALIZED is treated as success in case the library was initialized outside
// this refcount.
func (m *Module) initialize() error {
	initMu.Lock()
	defer initMu.Unlock()
	if m.initialized {
		return nil
	}
	if initCount == 0 {
		rv := m.c(func() C.CK_RV { return C.C_Initialize(nil) })
		if rv != C.CKR_OK && rv != C.CKR_CRYPTOKI_ALREADY_INITIALIZED {
			return cryptokiCallError("C_Initialize", CKRV(rv))
		}
	}
	initCount++
	m.initialized = true
	return nil
}

// Close drops this Module's hold on the global library. There is no dlopen
// handle to release (the archive stays mapped for the process lifetime); the
// only teardown is the process-global C_Finalize, which runs only when the LAST
// initialized Module closes — so closing one Module never finalizes the library
// out from under another that is still live.
//
// The shared worker stops (goroutine ends, thread unlocked) when the last open
// Module closes.
func (m *Module) Close() error {
	if m == nil || m.w == nil {
		return nil
	}
	initMu.Lock()
	defer initMu.Unlock()
	if m.initialized {
		initCount--
		if initCount == 0 {
			// Best-effort C_Finalize; its return is ignored.
			m.c(func() C.CK_RV { return C.C_Finalize(nil) })
		}
		m.initialized = false
	}
	m.fnList = nil
	m.w = nil
	if openCount--; openCount == 0 && cgoWorker != nil {
		cgoWorker.stop()
		cgoWorker = nil
	}
	if m.storeUnlock != nil {
		m.storeUnlock()
		m.storeUnlock = nil
	}
	return nil
}
