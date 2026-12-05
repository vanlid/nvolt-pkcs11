//go:build linux && pkcs11

package pkcs11

// swtpmModulePath: the purego loader dlopens the swtpm-built module file.
func swtpmModulePath(env string) string { return env }
