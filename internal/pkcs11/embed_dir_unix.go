//go:build unix

package pkcs11

import (
	"fmt"
	"os"
	"syscall"
)

// checkModuleDir refuses a directory the embedded module may not be
// extracted into and loaded from (review rc1 M12): a link, a non-directory or
// one owned by another user. Another local user who can write there could
// swap the module between the content check and dlopen.
//
//   - the extraction dir itself (parent false) must be owned by this user;
//     group/other write bits are removed (an older pqvolt created it 0755,
//     0775 under a umask of 002);
//   - its parent (the user cache dir; parent true) may also be owned by root
//     and group-writable (user private groups), but not writable by others.
func checkModuleDir(dir string, parent bool) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("check module cache dir: %w", err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("module cache dir %s is a symbolic link: refusing to load the embedded PKCS#11 module from it", dir)
	}
	if !fi.IsDir() {
		return fmt.Errorf("module cache dir %s is not a directory", dir)
	}
	owner := -1
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		owner = int(st.Uid)
	}
	mine := owner == os.Geteuid()
	if !mine && !(parent && owner == 0) {
		return fmt.Errorf("module cache dir %s is owned by another user (uid %d): refusing to load the embedded PKCS#11 module from it", dir, owner)
	}
	perm := fi.Mode().Perm()
	if parent {
		if perm&0o002 != 0 {
			return fmt.Errorf("module cache dir %s is writable by all users (mode %v): refusing to load the embedded PKCS#11 module from it", dir, perm)
		}
		return nil
	}
	if perm&0o022 != 0 {
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("module cache dir %s is writable by other users (mode %v) and cannot be made private: %w", dir, perm, err)
		}
	}
	return nil
}
