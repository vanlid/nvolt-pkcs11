//go:build windows

package pkcs11

import (
	"fmt"
	"os"
)

// checkModuleDir refuses a link or a non-directory (review rc1 M12). On
// Windows the per-user cache (%LocalAppData%) is protected by its ACL; mode
// bits and uids do not apply.
func checkModuleDir(dir string, _ bool) error { // parent: unused on Windows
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
	return nil
}
