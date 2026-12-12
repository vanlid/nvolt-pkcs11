//go:build darwin || (linux && pkcs11)

package keyprovider

import "github.com/ebitengine/purego"

// libfido2 loader on macOS and Linux (seal_fido2_libfido2.go).

func libfido2Dlopen(path string) (uintptr, error) {
	return purego.Dlopen(path, purego.RTLD_NOW|purego.RTLD_LOCAL)
}

func libfido2Dlsym(h uintptr, name string) (uintptr, error) { return purego.Dlsym(h, name) }

func libfido2Dlclose(h uintptr) error { return purego.Dlclose(h) }
