//go:build linux && tpm_static && !pkcs11

package cli

// swtpmCLITags builds the e2e binary with the cgo static loader (module linked
// in; needs CGO_ENABLED=1 and internal/pkcs11/dist/static).
const swtpmCLITags = "tpm_static"

// swtpmCLIKeyID is the e2e key id; the loaders differ so both passes can share one token.
const swtpmCLIKeyID = "62"
