package pkcs11

// Thread pinning for PKCS#11 modules (rc2 item 16).
//
// Every call into a module (C_GetFunctionList, C_Initialize .. C_Finalize,
// and the dlopen/dlclose around them) runs on ONE dedicated goroutine that
// holds runtime.LockOSThread for the module's lifetime, so the module only
// ever sees one OS thread. Other goroutines hand it closures over a channel.
//
// Why: the embedded wolfPKCS11 is built single-threaded, and in that mode
// wolfTPM keeps its active TPM context in a thread-local
// (`static THREAD_LS_T TPM2_CTX* gActiveTPM` in src/tpm2.c). Go schedules a
// goroutine on whatever OS thread is free, so without pinning a C_Decrypt
// could land on a thread where TPM2_GetActiveCtx() is NULL: TPM2_Load then
// fails with -173 (BAD_FUNC_ARG), which wolfPKCS11 surfaces as
// CKR_ENCRYPTED_DATA_INVALID (OAEP decrypt), CKR_FUNCTION_FAILED (keygen) or
// CKR_DEVICE_ERROR (C_Login). Measured on an AMD fTPM PC: 0-100% failures per
// run unpinned, 0/240 with the calls on one locked thread. Pinning is harmless
// for every other module (OpenSC, YubiKey, SoftHSM) and also satisfies
// modules that are not thread-safe at all.
//
// Re-entrancy: a call made from inside a dispatched closure (on the worker
// itself) runs inline; queueing it would deadlock the worker on itself. The
// worker is recognised by its OS thread id: while the worker goroutine holds
// LockOSThread no other goroutine can run on that thread, so "current thread
// id == worker thread id" means "this is the worker goroutine". On an OS with
// no cgo-free thread-id probe the goroutine id is used instead.

import (
	"bytes"
	"errors"
	"fmt"
	"runtime"
	"runtime/debug"
	"strconv"
	"sync"
)

// errWorkerClosed is returned for a call dispatched after the module's
// worker was stopped (the module was closed).
var errWorkerClosed = errors.New("pkcs11: module is closed")

// workerPanic carries a panic raised inside a dispatched closure back to the
// calling goroutine, which re-panics with it. Stack is the worker's stack at
// the panic (the caller's own stack shows only the dispatch).
type workerPanic struct {
	Value any
	Stack []byte
}

func (p *workerPanic) Error() string {
	return fmt.Sprintf("panic in PKCS#11 module worker: %v\n\nworker stack:\n%s", p.Value, p.Stack)
}

// threadWorker owns one OS thread for one module (library) and runs every
// closure handed to it there, one at a time, in arrival order.
type threadWorker struct {
	reqs chan func()
	quit chan struct{} // closed by stop
	done chan struct{} // closed when the worker goroutine has returned
	// tid is the worker's identity for the re-entrancy check (see callerKey);
	// written before newThreadWorker returns, read-only afterwards.
	tid      uint64
	stopOnce sync.Once
}

// newThreadWorker starts a worker goroutine, locks it to its OS thread and
// returns once it is ready.
func newThreadWorker() *threadWorker {
	w := &threadWorker{
		reqs: make(chan func()),
		quit: make(chan struct{}),
		done: make(chan struct{}),
	}
	ready := make(chan struct{})
	go w.loop(ready)
	<-ready
	return w
}

func (w *threadWorker) loop(ready chan<- struct{}) {
	runtime.LockOSThread()
	w.tid = callerKey()
	close(ready)
	defer close(w.done)
	defer runtime.UnlockOSThread()
	for {
		select {
		case f := <-w.reqs:
			f()
		case <-w.quit:
			return
		}
	}
}

// onWorker reports whether the caller is the worker goroutine itself.
func (w *threadWorker) onWorker() bool { return callerKey() == w.tid }

// do runs f on the worker's OS thread and returns when it has finished. A
// call from the worker itself runs f inline. A panic in f is re-raised in the
// caller as *workerPanic; the worker survives it. After stop, do returns
// errWorkerClosed without running f.
func (w *threadWorker) do(f func()) error {
	select {
	case <-w.quit:
		return errWorkerClosed
	default:
	}
	if w.onWorker() {
		f()
		return nil
	}
	var p *workerPanic
	finished := make(chan struct{})
	job := func() {
		defer close(finished)
		defer func() {
			if r := recover(); r != nil {
				p = &workerPanic{Value: r, Stack: debug.Stack()}
			}
		}()
		f()
	}
	select {
	case w.reqs <- job:
	case <-w.quit:
		return errWorkerClosed
	}
	<-finished
	if p != nil {
		panic(p)
	}
	return nil
}

// run is do for a closure that returns an error: the closure's error comes
// back unchanged (or errWorkerClosed if it never ran).
func (w *threadWorker) run(f func() error) error {
	var err error
	if derr := w.do(func() { err = f() }); derr != nil {
		return derr
	}
	return err
}

// openOnWorker runs open (a module's dlopen + C_GetFunctionList) on the new
// worker w and stops w when open fails or panics, so a failed Open never
// leaves a goroutine holding a locked OS thread. A panic is re-raised after
// the stop.
func openOnWorker[T any](w *threadWorker, open func() (T, error)) (T, error) {
	var v T
	ok := false
	defer func() {
		if !ok {
			w.stop()
		}
	}()
	err := w.run(func() (err error) { v, err = open(); return err })
	if err != nil {
		return v, err
	}
	ok = true
	return v, nil
}

// stop shuts the worker down: no new calls are accepted, the closure in
// progress (if any) finishes, the goroutine unlocks its thread and returns.
// stop waits for that unless it is called from the worker itself (then the
// worker returns right after the current closure). Idempotent.
func (w *threadWorker) stop() {
	w.stopOnce.Do(func() { close(w.quit) })
	if w.onWorker() {
		return
	}
	<-w.done
}

// callerKey identifies the calling goroutine's execution context for the
// re-entrancy check: the OS thread id where available (exact for a goroutine
// holding LockOSThread), else the goroutine id.
func callerKey() uint64 {
	if id, ok := currentThreadID(); ok {
		return id
	}
	return goroutineID()
}

// goroutineID parses the current goroutine's id from runtime.Stack ("goroutine
// 123 [running]:"). Only used on an OS without a thread-id probe.
func goroutineID() uint64 {
	var buf [64]byte
	b := buf[:runtime.Stack(buf[:], false)]
	b = bytes.TrimPrefix(b, []byte("goroutine "))
	if i := bytes.IndexByte(b, ' '); i > 0 {
		b = b[:i]
	}
	id, _ := strconv.ParseUint(string(b), 10, 64)
	return id
}
