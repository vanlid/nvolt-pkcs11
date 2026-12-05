//go:build linux && pkcs11

package cli

// swtpmCLITags builds the e2e binary with the purego loader (module dlopened
// from --pkcs11-module).
const swtpmCLITags = "pkcs11"

// swtpmCLIKeyID is the e2e key id; the loaders differ so both passes can share one token.
const swtpmCLIKeyID = "61"
