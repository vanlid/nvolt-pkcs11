package pkcs11

import "syscall"

// currentThreadID returns the calling OS thread's system-wide id
// (thread_selfid, the value pthread_threadid_np reports), cgo-free.
func currentThreadID() (uint64, bool) {
	id, _, errno := syscall.RawSyscall(syscall.SYS_THREAD_SELFID, 0, 0, 0)
	if errno != 0 {
		return 0, false
	}
	return uint64(id), true
}
