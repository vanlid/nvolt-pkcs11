package pkcs11

import "syscall"

// currentThreadID returns the calling OS thread's kernel id (gettid).
func currentThreadID() (uint64, bool) { return uint64(syscall.Gettid()), true }
