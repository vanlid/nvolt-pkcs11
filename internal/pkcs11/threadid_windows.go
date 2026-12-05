package pkcs11

import "golang.org/x/sys/windows"

// currentThreadID returns the calling OS thread's id (kernel32
// GetCurrentThreadId).
func currentThreadID() (uint64, bool) { return uint64(windows.GetCurrentThreadId()), true }
