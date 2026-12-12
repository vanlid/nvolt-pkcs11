package selfupdate

import (
	"runtime"

	"github.com/iluxav/nvolt/pkg/core/release"
)

// variantFromTags maps the build tags release.yml uses to the variant name in
// release.json. tpm_static wins over pkcs11 (no release combines them).
func variantFromTags(pkcs11, tpmStatic bool) string {
	switch {
	case tpmStatic:
		return release.VariantTPMStatic
	case pkcs11:
		return release.VariantPlain
	}
	return release.VariantNoPKCS11Static
}

// BuildVariant is this binary's variant, from its build tags: self-update
// pulls the same variant it is.
func BuildVariant() string { return variantFromTags(tagPKCS11, tagTPMStatic) }

// Platform is this binary's <goos>-<goarch>.
func Platform() string { return runtime.GOOS + "-" + runtime.GOARCH }
