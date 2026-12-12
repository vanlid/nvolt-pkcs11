//go:build windows

package keyprovider

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// libfido2 loader on Windows, only for the opt-in direct path (rc1 C4). The
// path is always absolute (libfido2Candidates: LIBFIDO2_PATH, no search), so
// no DLL is taken from the current directory or PATH;
// LOAD_WITH_ALTERED_SEARCH_PATH lets fido2.dll find its sibling DLLs
// (libcbor, zlib, libcrypto in Yubico's zip), as for PKCS#11 modules.

func libfido2Dlopen(path string) (uintptr, error) {
	h, err := windows.LoadLibraryEx(path, 0, windows.LOAD_WITH_ALTERED_SEARCH_PATH)
	if err != nil {
		return 0, fmt.Errorf("LoadLibraryEx %q: %w", path, err)
	}
	return uintptr(h), nil
}

func libfido2Dlsym(h uintptr, name string) (uintptr, error) {
	return windows.GetProcAddress(windows.Handle(h), name)
}

func libfido2Dlclose(h uintptr) error { return windows.FreeLibrary(windows.Handle(h)) }
