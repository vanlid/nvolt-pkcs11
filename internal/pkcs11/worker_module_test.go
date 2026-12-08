//go:build pkcs11

package pkcs11

import (
	"runtime"
	"sync"
	"testing"
)

// TestModuleCallsRunOnOneOSThread drives a real module (the SoftHSM fixture)
// through the public API from many goroutines, plus a second Module of the
// same library (ListTokensAndKeys opens its own), and records the OS thread
// of every Cryptoki call via testCallHook: all of them must land on the
// library worker's one thread, never on a caller's.
func TestModuleCallsRunOnOneOSThread(t *testing.T) {
	requireThreadID(t)
	path := testModulePath(t)

	var mu sync.Mutex
	threads := map[uint64]int{}
	callers := map[uint64]bool{}
	testCallHook = func(int) {
		id, _ := currentThreadID()
		mu.Lock()
		threads[id]++
		mu.Unlock()
	}
	defer func() { testCallHook = nil }()

	m, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 5; i++ {
				id, _ := currentThreadID()
				mu.Lock()
				callers[id] = true
				mu.Unlock()
				sess, err := m.OpenSession("nvolt-test")
				if err != nil {
					t.Error(err)
					return
				}
				runtime.Gosched()
				if err := sess.Login("1234"); err != nil {
					t.Error(err)
				}
				_ = sess.ListKeyIDs()
				if err := sess.Close(); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		if _, err := ListTokensAndKeys(path); err != nil {
			t.Error(err)
		}
	}()
	wg.Wait()
	workerTID := m.lib.w.tid
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}

	if len(threads) != 1 {
		t.Fatalf("module calls ran on %d OS threads, want 1: %v", len(threads), threads)
	}
	if _, ok := threads[workerTID]; !ok {
		t.Fatalf("module calls ran on %v, not on the worker thread %d", threads, workerTID)
	}
	if callers[workerTID] {
		t.Fatalf("a calling goroutine ran on the worker's locked thread %d", workerTID)
	}
}

// TestModulesOfOneLibraryShareWorker: a second Open of the same library joins
// the first one's worker; closing one Module neither finalizes the library
// nor stops the worker under the other, and the last Close stops it.
func TestModulesOfOneLibraryShareWorker(t *testing.T) {
	path := testModulePath(t)
	a, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Open(path)
	if err != nil {
		_ = a.Close()
		t.Fatal(err)
	}
	if a.lib != b.lib {
		t.Fatal("two Modules of one library got different workers")
	}
	lw := a.lib
	sa, err := a.OpenSession("nvolt-test")
	if err != nil {
		t.Fatal(err)
	}
	_ = sa.Close()
	sb, err := b.OpenSession("nvolt-test") // C_Initialize -> ALREADY_INITIALIZED: fine
	if err != nil {
		t.Fatalf("second Module of the same library: %v", err)
	}
	_ = sb.Close()

	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if err := a.Close(); err != nil { // idempotent
		t.Fatal(err)
	}
	sb, err = b.OpenSession("nvolt-test")
	if err != nil {
		t.Fatalf("library finalized/stopped under a live Module: %v", err)
	}
	_ = sb.Close()
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-lw.w.done:
	default:
		t.Fatal("library worker still running after the last Module closed")
	}
	libWorkersMu.Lock()
	for _, other := range libWorkers {
		if other == lw {
			t.Error("closed library's worker still registered")
		}
	}
	libWorkersMu.Unlock()
	if rv := b.call(idxGetSlotList, 1, 0, 0); CKRV(rv) != CKR_CRYPTOKI_NOT_INITIALIZED {
		t.Fatalf("call on a closed Module: %s, want CKR_CRYPTOKI_NOT_INITIALIZED", CKRV(rv))
	}
}
