//go:build pkcs11

// Package pkcs11 is a minimal, cgo-free PKCS#11 (Cryptoki 2.40) client built on
// purego. It implements only the calls nvolt needs.
package pkcs11

import (
	"fmt"
	"path/filepath"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"

	"github.com/iluxav/nvolt/internal/testguard"
)

// Module is an opened PKCS#11 provider.
type Module struct {
	handle uintptr // dlopen handle

	// fnList is the raw CK_FUNCTION_LIST_PTR returned by C_GetFunctionList. It
	// is kept as unsafe.Pointer (not uintptr) so cryptoki.go's fn() can read it
	// back with plain Pointer arithmetic (unsafe.Add) instead of converting a
	// stored uintptr back to unsafe.Pointer, which `go vet`'s unsafeptr check
	// (rightly) flags as a possible misuse since it can't verify the uintptr
	// still denotes a live pointer.
	fnList unsafe.Pointer

	// headerOffset is the byte offset of the first function pointer within
	// CK_FUNCTION_LIST, detected at Open (see detectHeaderOffset) rather than
	// assumed per platform.
	headerOffset int

	// name is the module's file name (or the built-in module's name), for
	// error messages that name the module (rc2 item 24 F).
	name string

	// storeUnlock releases the token store lock the built-in module holds
	// from Open to Close (nil for other modules).
	storeUnlock func()

	initOnce    sync.Once
	initErr     error
	initialized bool

	// lib is the per-library worker every call into this module runs on (see
	// worker.go): one OS-thread-locked goroutine per loaded library, shared by
	// all Modules opened on the same library handle.
	lib *libWorker
}

// libWorker is the thread worker of one loaded library plus the number of
// open Modules using it. dlopen returns the same handle for a library that is
// already loaded, and such Modules share the library's globals (including any
// thread-local state), so they share one worker too: keyed by handle.
//
// Because those Modules also share the library's Cryptoki state, C_Initialize
// and C_Finalize are per library, not per Module (as in the tpm_static
// loader): a second Module's C_Initialize answering
// CKR_CRYPTOKI_ALREADY_INITIALIZED counts as success, and C_Finalize runs only
// when the last open Module of the library closes, so closing one Module never
// finalizes the library under another that is still live.
type libWorker struct {
	w    *threadWorker
	refs int // open Modules; guarded by libWorkersMu
	// inited records that C_Initialize succeeded on this library; only read
	// and written on the worker goroutine.
	inited bool
}

// testCallHook, when set by a test, runs on the worker inside every call (so
// a test can record the OS thread the module is called on).
var testCallHook func(idx int)

// testCallOverride, when set by a test, may answer a call instead of the
// module (ok=true: rv is returned and the module is not called), to inject
// return codes a real module will not produce on demand (token removed, a
// sensitive derived secret; rc2 item 24 F).
var testCallOverride func(idx int) (rv uintptr, ok bool)

var (
	libWorkersMu sync.Mutex
	libWorkers   = map[uintptr]*libWorker{}
)

// call invokes the idx-th CK_FUNCTION_LIST entry with args on the module's
// worker thread and returns its raw CK_RV. All Cryptoki calls in this package
// go through here (never purego.SyscallN directly), so they all run on the
// library's one locked OS thread. go:uintptrescapes keeps any Go object whose
// address the caller converted to uintptr in the argument list alive (and
// heap-allocated, so it cannot move with a stack resize) until call returns,
// exactly as for purego.SyscallN itself; call blocks until the C function has
// returned on the worker. A call on a closed module returns
// CKR_CRYPTOKI_NOT_INITIALIZED instead of touching a released function list.
//
//go:uintptrescapes
func (m *Module) call(idx int, args ...uintptr) uintptr {
	var rv uintptr
	if m.lib == nil { // never opened via Open
		return uintptr(CKR_CRYPTOKI_NOT_INITIALIZED)
	}
	if err := m.lib.w.do(func() {
		if testCallHook != nil {
			testCallHook(idx)
		}
		if m.fnList == nil {
			rv = uintptr(CKR_CRYPTOKI_NOT_INITIALIZED)
			return
		}
		if testCallOverride != nil {
			if r, ok := testCallOverride(idx); ok {
				rv = r
				return
			}
		}
		rv, _, _ = purego.SyscallN(m.fn(idx), args...)
	}); err != nil {
		return uintptr(CKR_CRYPTOKI_NOT_INITIALIZED)
	}
	return rv
}

// initialize calls C_Initialize exactly once per module. Cryptoki forbids a
// second C_Initialize without an intervening C_Finalize, so all session setup
// funnels through here.
func (m *Module) initialize() error {
	m.initOnce.Do(func() {
		if m.lib == nil {
			m.initErr = errWorkerClosed
			return
		}
		m.initErr = m.lib.w.run(func() error {
			rv := m.call(idxInitialize, 0) // inline: already on the worker
			if code := rvOf(rv); code != CKR_OK &&
				!(code == CKR_CRYPTOKI_ALREADY_INITIALIZED && m.lib.inited) {
				return fmt.Errorf("C_Initialize: %s", code)
			}
			m.lib.inited = true
			m.initialized = true
			return nil
		})
	})
	return m.initErr
}

// Open dlopens the module and resolves its function list via C_GetFunctionList.
// The "embedded" sentinel is materialized to a real file first, so nvolt's
// built-in wolfPKCS11 module loads like any other path. The dlopen (which runs
// the library's initialisers) and C_GetFunctionList already run on a thread
// worker; if the library was loaded before (same handle), the Module joins
// that library's existing worker instead.
func Open(path string) (*Module, error) {
	name := filepath.Base(path)
	if path == embeddedModuleSentinel {
		// Test binaries open the built-in module only with
		// NVOLT_TEST_BUILTIN_MODULE=1 (swtpm scripts): it reaches the real
		// TPM and token store (internal/testguard).
		if err := testguard.BuiltinModuleError(); err != nil {
			return nil, err
		}
		name = "built-in wolfPKCS11 (TPM)"
		extracted, err := extractEmbeddedModule()
		if err != nil {
			return nil, err
		}
		// Before the library is loaded or initialized: back up a 2.1-era
		// token store once if this module is wolfPKCS11 >= 2.2 (tokenstore.go).
		// Fails closed. Only the built-in module: its store is nvolt's.
		if err := prepareWolfTokenStore(wolfModuleVersion(embeddedModuleBytes)); err != nil {
			return nil, err
		}
		path = extracted
		// One pqvolt process at a time on nvolt's token store (review 3):
		// wolfPKCS11 writes the whole store at C_Finalize, so two processes
		// would overwrite each other's changes (a migration, a new sealing
		// key). Held until Close (after C_Finalize).
		unlock, err := lockTokenStoreSession()
		if err != nil {
			return nil, err
		}
		m, err := openModule(path)
		if err != nil {
			unlock()
			return nil, err
		}
		m.name = name
		m.storeUnlock = unlock
		return m, nil
	}
	// Test binaries may load only test modules (SoftHSM, the swtpm-built
	// module, a module named by NVOLT_TEST_PKCS11_MODULE ...), never the
	// installed OpenSC/ykcs11 or another auto-detected system module: a
	// test PIN on a YubiKey burns PIV PIN tries (internal/testguard).
	if err := testguard.PKCS11ModuleError(path); err != nil {
		return nil, err
	}
	m, err := openModule(path)
	if err != nil {
		return nil, err
	}
	m.name = name
	return m, nil
}

// openModule dlopens path on a thread worker (Open's body).
func openModule(path string) (*Module, error) {
	w := newThreadWorker()
	m, err := openOnWorker(w, func() (*Module, error) { return openOnThread(path) })
	if err != nil {
		return nil, err
	}
	libWorkersMu.Lock()
	lw := libWorkers[m.handle]
	if lw == nil {
		lw = &libWorker{w: w}
		libWorkers[m.handle] = lw
	} else {
		w.stop() // the library already has its thread; use that one
	}
	lw.refs++
	m.lib = lw
	libWorkersMu.Unlock()
	return m, nil
}

// openOnThread is Open's body, run on the new worker's thread.
func openOnThread(path string) (*Module, error) {
	handle, err := dlopen(path)
	if err != nil {
		return nil, fmt.Errorf("dlopen %q: %w", path, err)
	}
	sym, err := dlsym(handle, "C_GetFunctionList")
	if err != nil {
		_ = dlclose(handle)
		return nil, fmt.Errorf("not a PKCS#11 module (no C_GetFunctionList): %q: %w", path, err)
	}
	var fnList unsafe.Pointer
	// CK_RV C_GetFunctionList(CK_FUNCTION_LIST_PTR_PTR)
	rv, _, _ := purego.SyscallN(sym, uintptr(unsafe.Pointer(&fnList)))
	if rvOf(rv) != CKR_OK {
		_ = dlclose(handle)
		return nil, fmt.Errorf("C_GetFunctionList: %s", rvOf(rv))
	}
	offset, err := detectHeaderOffset(fnList, sym)
	if err != nil {
		_ = dlclose(handle)
		return nil, fmt.Errorf("%q: %w", path, err)
	}
	return &Module{handle: handle, fnList: fnList, headerOffset: offset}, nil
}

// detectHeaderOffset finds the byte offset of the function-pointer array inside
// CK_FUNCTION_LIST. The struct begins with a 2-byte CK_VERSION; how much
// padding follows depends on how the module's Cryptoki headers were compiled —
// naturally aligned (offset 8) or #pragma pack(1), as on Windows (offset 2).
//
// The fast path uses the fact that an ordinary module's list holds a pointer to
// C_GetFunctionList equal to the address we just called (sym); the matching
// offset is the one whose C_GetFunctionList entry equals sym. That equality does
// NOT hold for wrapping proxies (e.g. p11-kit-proxy), which expose their own
// internal C_GetFunctionList in the list — so we fall back to the offset whose
// mandatory entry points are all sane addresses. A wrong offset slides the array
// across the version/padding bytes and reads back nil or non-canonical values,
// so this disambiguates 8 vs 2 without assuming a per-platform constant. Both
// candidate reads stay well within the (far larger) list, so probing never
// dereferences out of bounds.
func detectHeaderOffset(fnList unsafe.Pointer, sym uintptr) (int, error) {
	for _, off := range []int{8, 2} {
		arr := (*[80]uintptr)(unsafe.Add(fnList, off))
		if arr[idxGetFunctionList] == sym {
			return off, nil
		}
	}
	for _, off := range []int{8, 2} {
		if looksLikeFunctionTable((*[80]uintptr)(unsafe.Add(fnList, off))) {
			return off, nil
		}
	}
	return 0, fmt.Errorf("could not resolve CK_FUNCTION_LIST layout: no offset yields a valid function table")
}

// looksLikeFunctionTable reports whether the mandatory (never-optional) Cryptoki
// entry points at this offset are all plausible code addresses: non-nil and
// canonical (below 2^48 on the LP64/LLP64 targets nvolt supports). At a wrong
// offset the pointer array slides across the 2-byte version and its padding,
// shifting real pointer bytes into the high bits, so at least one mandatory
// entry reads back as nil or non-canonical — which is how a proxy's true offset
// is told apart from the wrong one.
func looksLikeFunctionTable(arr *[80]uintptr) bool {
	const canonicalMax = uintptr(1) << 48
	for _, i := range []int{idxInitialize, idxFinalize, idxGetFunctionList} {
		if p := arr[i]; p == 0 || p >= canonicalMax {
			return false
		}
	}
	return true
}

// Close finalizes the library (if initialized) and releases the module handle,
// both on the library's worker thread. When the last Module of that library
// closes, the worker stops (its goroutine ends and unlocks the thread).
func (m *Module) Close() error {
	if m.lib == nil {
		return nil
	}
	libWorkersMu.Lock()
	defer libWorkersMu.Unlock()
	lw := m.lib
	var err error
	var handle uintptr
	if derr := lw.w.do(func() {
		if m.handle == 0 {
			return // already closed
		}
		handle = m.handle
		if lw.refs == 1 && lw.inited {
			// Last open Module of this library: best-effort C_Finalize; ignore
			// its return so Dlclose always runs.
			_, _, _ = purego.SyscallN(m.fn(idxFinalize), 0)
			lw.inited = false
		}
		err = dlclose(m.handle)
		m.handle, m.fnList = 0, nil
	}); derr != nil || handle == 0 {
		return nil // already closed (worker stopped or handle released)
	}
	if lw.refs--; lw.refs == 0 {
		delete(libWorkers, handle)
		lw.w.stop()
	}
	if m.storeUnlock != nil {
		m.storeUnlock()
		m.storeUnlock = nil
	}
	return err
}
