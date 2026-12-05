package pkcs11

import (
	"errors"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// requireThreadID skips when this OS has no cgo-free thread-id probe.
func requireThreadID(t *testing.T) {
	t.Helper()
	if _, ok := currentThreadID(); !ok {
		t.Skipf("no OS thread id probe on %s", runtime.GOOS)
	}
}

func tid(t *testing.T) uint64 {
	id, _ := currentThreadID()
	return id
}

// withTimeout fails the test instead of hanging forever on a deadlock.
func withTimeout(t *testing.T, d time.Duration, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("timed out after %v (deadlock?)", d)
	}
}

// TestWorkerRunsAllCallsOnOneOSThread is the core property behind item 16: a
// module's calls must all execute on one OS thread, whichever goroutine (and
// so whichever OS thread) issues them. Many goroutines dispatch with Gosched
// in between; every dispatched closure records its OS thread id. The callers
// also record their own thread id around each dispatch and must never be on
// the worker's thread (that thread is locked to the worker goroutine), which
// shows the dispatch really crossed threads instead of running inline.
func TestWorkerRunsAllCallsOnOneOSThread(t *testing.T) {
	requireThreadID(t)
	w := newThreadWorker()
	defer w.stop()

	const goroutines, calls = 32, 50
	var mu sync.Mutex
	inside := map[uint64]int{}
	callers := map[uint64]int{}
	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < calls; i++ {
				before := tid(t)
				runtime.Gosched()
				if err := w.do(func() {
					id := tid(t)
					mu.Lock()
					inside[id]++
					mu.Unlock()
				}); err != nil {
					t.Error(err)
					return
				}
				after := tid(t)
				mu.Lock()
				callers[before]++
				callers[after]++
				mu.Unlock()
				runtime.Gosched()
			}
		}()
	}
	withTimeout(t, 30*time.Second, wg.Wait)

	if len(inside) != 1 {
		t.Fatalf("module calls ran on %d OS threads, want 1: %v", len(inside), inside)
	}
	for id, n := range inside {
		if n != goroutines*calls {
			t.Fatalf("worker thread ran %d calls, want %d", n, goroutines*calls)
		}
		if id != w.tid {
			t.Fatalf("calls ran on thread %d, worker reports %d", id, w.tid)
		}
	}
	if _, onWorker := callers[w.tid]; onWorker {
		t.Fatalf("a calling goroutine ran on the worker's locked thread %d: %v", w.tid, callers)
	}
	t.Logf("worker thread %d; callers ran on %d distinct threads", w.tid, len(callers))
}

// TestWorkerReentrantCallRunsInline: a call made from inside a dispatched
// closure (e.g. a Session method that calls another Module method) must run
// inline on the worker, not queue behind itself and deadlock.
func TestWorkerReentrantCallRunsInline(t *testing.T) {
	requireThreadID(t)
	w := newThreadWorker()
	defer w.stop()
	var outer, inner, innermost uint64
	withTimeout(t, 5*time.Second, func() {
		err := w.do(func() {
			outer = tid(t)
			if err := w.do(func() {
				inner = tid(t)
				_ = w.do(func() { innermost = tid(t) })
			}); err != nil {
				t.Error(err)
			}
		})
		if err != nil {
			t.Error(err)
		}
	})
	if outer != w.tid || inner != w.tid || innermost != w.tid {
		t.Fatalf("re-entrant calls left the worker thread: outer=%d inner=%d innermost=%d worker=%d",
			outer, inner, innermost, w.tid)
	}
}

// TestWorkerStop: stop ends the goroutine (done closed), later calls fail
// with errWorkerClosed instead of hanging, and stop is idempotent.
func TestWorkerStop(t *testing.T) {
	w := newThreadWorker()
	ran := false
	if err := w.do(func() { ran = true }); err != nil || !ran {
		t.Fatalf("do before stop: ran=%v err=%v", ran, err)
	}
	withTimeout(t, 5*time.Second, w.stop)
	select {
	case <-w.done:
	default:
		t.Fatal("worker goroutine still running after stop")
	}
	withTimeout(t, 5*time.Second, func() {
		if err := w.do(func() { t.Error("closure ran after stop") }); !errors.Is(err, errWorkerClosed) {
			t.Errorf("do after stop: err=%v, want errWorkerClosed", err)
		}
	})
	withTimeout(t, 5*time.Second, w.stop) // idempotent
}

// TestWorkerStopFromInsideWorker: Close may run on the worker (re-entrantly);
// stopping from there must not wait for itself.
func TestWorkerStopFromInsideWorker(t *testing.T) {
	w := newThreadWorker()
	withTimeout(t, 5*time.Second, func() {
		if err := w.do(w.stop); err != nil {
			t.Error(err)
		}
		<-w.done
	})
	if err := w.do(func() {}); !errors.Is(err, errWorkerClosed) {
		t.Fatalf("do after in-worker stop: %v", err)
	}
}

// TestWorkerStopWithConcurrentCallers: stop racing many callers never
// deadlocks; each caller either ran or got errWorkerClosed.
func TestWorkerStopWithConcurrentCallers(t *testing.T) {
	w := newThreadWorker()
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				if err := w.do(runtime.Gosched); err != nil {
					if !errors.Is(err, errWorkerClosed) {
						t.Error(err)
					}
					return
				}
			}
		}()
	}
	time.Sleep(time.Millisecond)
	withTimeout(t, 10*time.Second, func() { w.stop(); wg.Wait() })
}

// TestWorkerRunPropagatesError: run hands the closure's error back to the
// caller unchanged (errors.Is works through it).
func TestWorkerRunPropagatesError(t *testing.T) {
	w := newThreadWorker()
	defer w.stop()
	sentinel := errors.New("boom")
	if err := w.run(func() error { return sentinel }); !errors.Is(err, sentinel) {
		t.Fatalf("run err=%v, want %v", err, sentinel)
	}
	if err := w.run(func() error { return nil }); err != nil {
		t.Fatalf("run nil: %v", err)
	}
}

// TestWorkerPanicPropagatesToCaller: a panic in a dispatched closure is
// re-raised in the calling goroutine (with the worker's stack attached), and
// the worker survives to serve later calls on the same thread.
func TestWorkerPanicPropagatesToCaller(t *testing.T) {
	w := newThreadWorker()
	defer w.stop()
	before := w.tid
	func() {
		defer func() {
			r := recover()
			p, ok := r.(*workerPanic)
			if !ok {
				t.Fatalf("recovered %T %v, want *workerPanic", r, r)
			}
			if p.Value != "kaboom" {
				t.Fatalf("panic value %v, want kaboom", p.Value)
			}
			if !strings.Contains(p.Error(), "kaboom") || len(p.Stack) == 0 {
				t.Fatalf("panic lacks value/stack: %q", p.Error())
			}
		}()
		_ = w.do(func() { panic("kaboom") })
		t.Fatal("do returned normally after a panic")
	}()
	var after uint64
	if err := w.do(func() { after = tid(t) }); err != nil {
		t.Fatalf("worker dead after panic: %v", err)
	}
	if _, ok := currentThreadID(); ok && after != before {
		t.Fatalf("worker moved threads after a panic: %d -> %d", before, after)
	}
}

// TestManyWorkersDistinctThreads: one worker per module, each pinned to its
// own thread, all usable concurrently.
func TestManyWorkersDistinctThreads(t *testing.T) {
	requireThreadID(t)
	const n = 8
	ws := make([]*threadWorker, n)
	for i := range ws {
		ws[i] = newThreadWorker()
	}
	defer func() {
		for _, w := range ws {
			w.stop()
		}
	}()
	seen := map[uint64]bool{}
	for _, w := range ws {
		if seen[w.tid] {
			t.Fatalf("two workers share thread %d", w.tid)
		}
		seen[w.tid] = true
	}
	var wg sync.WaitGroup
	for i, w := range ws {
		wg.Add(1)
		go func(i int, w *threadWorker) {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				_ = w.do(func() {
					if got := tid(t); got != w.tid {
						t.Errorf("worker %d call on thread %d, want %d", i, got, w.tid)
					}
				})
				runtime.Gosched()
			}
		}(i, w)
	}
	withTimeout(t, 30*time.Second, wg.Wait)
}

// A panic while opening a module (inside openOnThread) must not leak the new
// worker and its locked OS thread: the worker is stopped before the panic
// reaches the caller.
func TestOpenOnWorkerPanicStopsWorker(t *testing.T) {
	w := newThreadWorker()
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("panic not propagated")
			}
		}()
		_, _ = openOnWorker(w, func() (int, error) { panic("boom in dlopen") })
	}()
	select {
	case <-w.done:
	case <-time.After(5 * time.Second):
		t.Fatal("worker still running after a panic in open")
	}
}
