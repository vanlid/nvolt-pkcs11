//go:build !linux && !darwin && !windows

package pkcs11

// currentThreadID has no cgo-free probe on this OS; the worker falls back to
// goroutine identity for its re-entrancy check (see callerKey).
func currentThreadID() (uint64, bool) { return 0, false }
