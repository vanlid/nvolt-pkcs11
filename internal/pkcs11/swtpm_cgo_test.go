//go:build linux && tpm_static && !pkcs11

package pkcs11

// swtpmModulePath: the tpm_static loader has the module linked in; Open
// ignores the path.
func swtpmModulePath(string) string { return "builtin" }
