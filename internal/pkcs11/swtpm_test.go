//go:build linux && (pkcs11 || tpm_static)

package pkcs11

// swtpm-backed integration tests: the wolfPKCS11 module built with
// TPM_INTERFACE=swtpm against a throwaway swtpm (libtpms) instance. Skipped
// unless NVOLT_TEST_SWTPM is set; run them with
//
//	scripts/swtpm-test.sh go test -tags pkcs11 -run Swtpm -v ./internal/pkcs11/
//	scripts/swtpm-test.sh env CGO_ENABLED=1 go test -tags tpm_static -run 'Swtpm|Cgo' -v ./internal/pkcs11/
//
// The same file builds for the purego loader (-tags pkcs11, module path from
// NVOLT_SWTPM_MODULE) and the cgo static loader (-tags tpm_static, module
// linked in); swtpmModulePath picks the right Open argument.

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"fmt"
	"os"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/iluxav/nvolt/internal/hsmtest"
)

// swtpmToken opens the module, finds the TPM token and brings it up with pin
// (C_InitToken + C_InitPIN on the first use of a fresh swtpm state; a no-op
// afterwards). It runs with the calling goroutine locked to its OS thread so
// the setup itself is deterministic on module builds whose TPM context is
// thread-local; callers that want to exercise thread migration unlock after.
// The module is closed at test cleanup.
func swtpmToken(t *testing.T) (m *Module, label, pin string) {
	t.Helper()
	path, pin := hsmtest.Swtpm(t)
	path = swtpmModulePath(path)

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	// Discover the token label first, in its own Open/Close (one module
	// instance at a time: C_Initialize is process-wide).
	toks, err := ListTokensAndKeys(path)
	if err != nil {
		t.Fatalf("ListTokensAndKeys(%s): %v", path, err)
	}
	if len(toks) == 0 {
		t.Fatal("no token on the swtpm-backed module")
	}
	label = toks[0].Label

	m, err = Open(path)
	if err != nil {
		t.Fatalf("Open(%s): %v", path, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if _, err := m.EnsureTokenInitialized(label, pin, nil); err != nil {
		t.Fatalf("EnsureTokenInitialized(%q): %v", label, err)
	}
	return m, label, pin
}

// swtpmRSAKey returns a logged-in RW session plus the RSA private key with id
// (generated on the TPM on first use) and its public half. The session stays
// open until cleanup so the application stays logged in for sibling sessions.
func swtpmRSAKey(t *testing.T, m *Module, label, pin string, id []byte) (*Session, Object, *rsa.PublicKey) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	sess, err := m.OpenSessionRW(label)
	if err != nil {
		t.Fatalf("OpenSessionRW: %v", err)
	}
	t.Cleanup(func() { _ = sess.Close() })
	if err := sess.Login(pin); err != nil {
		t.Fatalf("Login: %v", err)
	}
	priv, err := sess.FindRSAPrivateKey(id)
	if err != nil {
		if priv, err = sess.GenerateRSAKeyPair("nvolt-swtpm", id, 2048); err != nil {
			t.Fatalf("GenerateRSAKeyPair: %v", err)
		}
	}
	pub, err := sess.RSAPublicKey(priv)
	if err != nil {
		t.Fatalf("RSAPublicKey: %v", err)
	}
	return sess, priv, pub
}

// TestSwtpmListTokens is the purego counterpart of TestCgoListTokens (which
// covers the tpm_static loader under NVOLT_TEST_TPM): the module enumerates
// the swtpm-backed token.
func TestSwtpmListTokens(t *testing.T) {
	path, _ := hsmtest.Swtpm(t)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	toks, err := ListTokensAndKeys(swtpmModulePath(path))
	if err != nil {
		t.Fatalf("ListTokensAndKeys: %v", err)
	}
	if len(toks) == 0 {
		t.Fatal("expected at least one token from the swtpm-backed module")
	}
	for _, tk := range toks {
		t.Logf("token %q: %d RSA keys", tk.Label, len(tk.Keys))
	}
}

// TestSwtpmRSAKeygenOAEP: C_GenerateKeyPair on the TPM, then a native
// CKM_RSA_PKCS_OAEP (SHA-256) decrypt of a ciphertext made in Go, and the key
// is found again by id from a second session.
func TestSwtpmRSAKeygenOAEP(t *testing.T) {
	runtime.LockOSThread() // setup and use on the thread that ran C_Initialize
	defer runtime.UnlockOSThread()
	m, label, pin := swtpmToken(t)
	sess, priv, pub := swtpmRSAKey(t, m, label, pin, []byte{0x51})
	if bits := pub.N.BitLen(); bits != 2048 {
		t.Fatalf("generated key is %d bits, want 2048", bits)
	}
	msg := []byte("nvolt-master-key-32-bytes-swtpm!")
	ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := sess.DecryptOAEPSHA256(priv, ct)
	if err != nil {
		t.Fatalf("DecryptOAEPSHA256: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("OAEP round trip mismatch: %q", got)
	}

	s2, err := m.OpenSession(label)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s2.Close() }()
	priv2, err := s2.FindRSAPrivateKey([]byte{0x51})
	if err != nil {
		t.Fatalf("FindRSAPrivateKey from a second session: %v", err)
	}
	if got, err := s2.DecryptOAEPSHA256(priv2, ct); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("decrypt from a second session: %v", err)
	}
}

// TestSwtpmAESGCM: a TPM-token AES-256 key (what the tpm seed sealer uses)
// seals and opens with CKM_AES_GCM; wrong AAD fails.
func TestSwtpmAESGCM(t *testing.T) {
	runtime.LockOSThread() // setup and use on the thread that ran C_Initialize
	defer runtime.UnlockOSThread()
	m, label, pin := swtpmToken(t)
	sess, _, _ := swtpmRSAKey(t, m, label, pin, []byte{0x51})
	key, found, err := sess.FindSecretKey("nvolt-swtpm-aes")
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		if key, err = sess.GenerateAESKey("nvolt-swtpm-aes", 256); err != nil {
			t.Fatalf("GenerateAESKey: %v", err)
		}
	}
	if err := sess.VerifySealingKey(key); err != nil {
		t.Fatalf("VerifySealingKey: %v", err)
	}
	iv := bytes.Repeat([]byte{0x24}, 12)
	aad := []byte("nvolt/seal/tpm|swtpm")
	pt := bytes.Repeat([]byte{9}, 64)
	ct, err := sess.EncryptAESGCM(key, iv, aad, pt)
	if err != nil {
		t.Fatalf("EncryptAESGCM: %v", err)
	}
	got, err := sess.DecryptAESGCM(key, iv, aad, ct)
	if err != nil || !bytes.Equal(got, pt) {
		t.Fatalf("DecryptAESGCM: %v", err)
	}
	if _, err := sess.DecryptAESGCM(key, iv, []byte("other"), ct); err == nil {
		t.Fatal("decrypt with wrong AAD succeeded")
	}
}

func swtpmEnvInt(name string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(name)); err == nil && v > 0 {
		return v
	}
	return def
}

var swtpmCKR = regexp.MustCompile(`CKR_[A-Z_]+|0x[0-9a-fA-F]+`)

// swtpmThreadRun is the item-16 regression: G goroutines x N iterations of
// RSA-OAEP decrypts, each iteration on a long-lived per-goroutine session or a
// brand-new session, while the callers churn OS threads (runtime.Gosched,
// LockOSThread/UnlockOSThread pairs, blocking syscalls, and helper goroutines
// that keep their thread wired so other callers land on other threads). With serialize, a test-level mutex makes the module calls
// strictly sequential, so any failure is purely thread affinity (wolfTPM's
// THREAD_LS_T gActiveTPM); without it the calls are also concurrent, which a
// single-threaded module only survives if the loader serialises them.
func swtpmThreadRun(t *testing.T, serialize bool) {
	// Skip before locking the thread: t.Skip is runtime.Goexit, and a
	// goroutine that exits while LockOSThread'd crashes a CGO_ENABLED=0
	// purego binary (fakecgo thread exit), e.g. in scripts/softhsm-test.sh.
	hsmtest.Swtpm(t)
	// Setup (C_Initialize, token init, login, keygen) on one locked thread so it
	// is deterministic; only the workload below is exposed to thread migration.
	runtime.LockOSThread()
	m, label, pin := swtpmToken(t)
	_, priv, pub := swtpmRSAKey(t, m, label, pin, []byte{0x52})
	runtime.UnlockOSThread()
	msg := []byte("nvolt-master-key-32-bytes-thread")
	ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, msg, nil)
	if err != nil {
		t.Fatal(err)
	}

	G := swtpmEnvInt("NVOLT_SWTPM_GOROUTINES", 16)
	N := swtpmEnvInt("NVOLT_SWTPM_ITER", 30)

	var (
		serial  sync.Mutex
		statsMu sync.Mutex
		fails   int
		codes   = map[string]int{}
		tids    = map[int]int{}
		samples []string
	)
	record := func(tid int, what string, err error) {
		statsMu.Lock()
		defer statsMu.Unlock()
		tids[tid]++
		if err == nil {
			return
		}
		fails++
		c := strings.Join(swtpmCKR.FindAllString(err.Error(), -1), "/")
		if c == "" {
			c = "other"
		}
		codes[what+":"+c]++
		if len(samples) < 8 {
			samples = append(samples, fmt.Sprintf("tid %d %s: %v", tid, what, err))
		}
	}
	lock := func() func() {
		if !serialize {
			return func() {}
		}
		serial.Lock()
		return serial.Unlock
	}
	decrypt := func(s *Session) error {
		got, err := s.DecryptOAEPSHA256(priv, ct)
		if err == nil && !bytes.Equal(got, msg) {
			err = fmt.Errorf("plaintext mismatch")
		}
		return err
	}
	freshSession := func() (string, error) {
		s, err := m.OpenSession(label)
		if err != nil {
			return "open", err
		}
		defer func() { _ = s.Close() }()
		return "decrypt-new", decrypt(s)
	}

	var wg sync.WaitGroup
	for g := 0; g < G; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			unlock := lock()
			own, err := m.OpenSession(label)
			record(syscall.Gettid(), "open", err)
			unlock()
			if err != nil {
				return
			}
			defer func() { u := lock(); _ = own.Close(); u() }()
			for i := 0; i < N; i++ {
				runtime.Gosched()
				switch (g + i) % 4 {
				case 0: // long-lived session
					u := lock()
					record(syscall.Gettid(), "decrypt-own", decrypt(own))
					u()
				case 1: // new session, caller wired to its thread for the call
					runtime.LockOSThread()
					u := lock()
					what, err := freshSession()
					record(syscall.Gettid(), what, err)
					u()
					runtime.UnlockOSThread()
				case 2: // a helper goroutine that keeps its thread wired for a while
					// after the call, so the other callers are pushed onto other
					// OS threads. It unlocks before returning: a goroutine that
					// exits locked kills its thread, which segfaults a purego
					// (CGO_ENABLED=0, fakecgo) binary on linux even with no module
					// loaded at all.
					done := make(chan struct{})
					go func() {
						defer close(done)
						runtime.LockOSThread()
						defer runtime.UnlockOSThread()
						u := lock()
						what, err := freshSession()
						record(syscall.Gettid(), what, err)
						u()
						time.Sleep(time.Millisecond)
					}()
					<-done
				case 3: // blocking syscall first, so the scheduler hands the P off
					time.Sleep(time.Duration(g%3) * time.Millisecond)
					_, _ = os.Stat("/proc/self/status")
					u := lock()
					record(syscall.Gettid(), "decrypt-own", decrypt(own))
					u()
				}
			}
		}(g)
	}
	wg.Wait()

	ops := 0
	for _, n := range tids {
		ops += n
	}
	var cs []string
	for c, n := range codes {
		cs = append(cs, fmt.Sprintf("%s=%d", c, n))
	}
	sort.Strings(cs)
	t.Logf("SWTPM-THREAD serialize=%v goroutines=%d iter=%d ops=%d failures=%d (%.1f%%) os-threads=%d GOMAXPROCS=%d codes=[%s]",
		serialize, G, N, ops, fails, 100*float64(fails)/float64(max(ops, 1)), len(tids), runtime.GOMAXPROCS(0), strings.Join(cs, " "))
	for _, s := range samples {
		t.Logf("  %s", s)
	}
	if fails > 0 {
		t.Errorf("%d/%d module calls failed across %d OS threads (want 0)", fails, ops, len(tids))
	}
}

// TestSwtpmThreadAffinity: module calls from many goroutines on many OS
// threads, strictly one at a time. Fails on a loader that lets calls run on
// whichever thread the goroutine happens to be on (pre item-16 code).
func TestSwtpmThreadAffinity(t *testing.T) { swtpmThreadRun(t, true) }

// TestSwtpmConcurrentCallers: the same workload without test-side
// serialisation: the loader itself must serialise the calls onto the module's
// thread. (Kept last in the file: on a loader without that, a single-threaded
// module may crash rather than return errors.)
func TestSwtpmConcurrentCallers(t *testing.T) {
	if os.Getenv("NVOLT_SWTPM_SKIP_CONCURRENT") != "" {
		t.Skip("NVOLT_SWTPM_SKIP_CONCURRENT set")
	}
	swtpmThreadRun(t, false)
}
