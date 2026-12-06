package keyprovider

import (
	"testing"

	"github.com/iluxav/nvolt/pkg/core/seal"
)

// TestFIDO2PINOncePerProcess (rc2 finding 7 d): with the process PIN cache
// (the real libfido2 device), one command's unseal, seal and round-trip
// check ask for the FIDO2 PIN once, also across sealers; ForgetFIDO2PIN (at
// command exit) wipes it, and a wrong cached PIN is dropped and asked again.
func TestFIDO2PINOncePerProcess(t *testing.T) {
	auth := newFakeAuthenticator("135790")
	cache := &fido2PINCache{}
	asked := 0
	pin := "135790"
	newDev := func() *libfido2Device {
		return &libfido2Device{
			backend: &fakeCTAPBackend{auth: auth},
			readPIN: func() ([]byte, error) { asked++; return []byte(pin), nil },
			notify:  func(string) {},
			procPIN: cache,
		}
	}
	s1, _ := newFIDO2Sealer(newDev(), "m-once", nil)
	blob, err := seal.SealSeed(s1, fido2Seed())
	if err != nil {
		t.Fatal(err)
	}
	// A second sealer in the same process (as `machine upgrade --rotate-pq`
	// builds one per step).
	s2, _ := newFIDO2Sealer(newDev(), "m-once", nil)
	if _, err := seal.UnsealSeed(s2, blob); err != nil {
		t.Fatal(err)
	}
	if _, err := seal.UnsealSeed(s1, blob); err != nil {
		t.Fatal(err)
	}
	if asked != 1 {
		t.Fatalf("PIN asked %d times in one process, want 1", asked)
	}
	if d := newDev(); d.pin != nil {
		t.Fatal("a new device holds a PIN before use")
	}

	cache.forget()
	if cache.get() != nil {
		t.Fatal("PIN kept after forget")
	}
	if _, err := seal.UnsealSeed(s2, blob); err != nil || asked != 2 {
		t.Fatalf("after forget: %v (asked %d, want 2)", err, asked)
	}

	// The key's PIN changed meanwhile: the cached one is wrong, dropped,
	// and the new one asked for.
	auth.pin = "246800"
	pin = "246800"
	if _, err := seal.UnsealSeed(s2, blob); err != nil || asked != 3 {
		t.Fatalf("wrong cached PIN: %v (asked %d, want 3)", err, asked)
	}
	if got := cache.get(); string(got) != "246800" {
		t.Fatalf("cache holds %q after the retry", got)
	}

	// The exported reset reaches the process cache.
	processFIDO2PIN.set([]byte("1"))
	ForgetFIDO2PIN()
	if processFIDO2PIN.get() != nil {
		t.Fatal("ForgetFIDO2PIN did not wipe the process PIN")
	}
}
