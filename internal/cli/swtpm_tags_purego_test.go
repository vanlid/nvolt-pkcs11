//go:build linux && pkcs11

package cli

// swtpmCLITags builds the e2e binary with the purego loader (module dlopened
// from --pkcs11-module).
const swtpmCLITags = "pkcs11"
