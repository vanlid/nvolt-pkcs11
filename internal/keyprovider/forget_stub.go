//go:build !pkcs11 && !tpm_static

package keyprovider

// ForgetTokenObjects needs a PKCS#11 loader; this build has none.
func ForgetTokenObjects(TokenForget) (TokenForgetResult, error) {
	return TokenForgetResult{}, errNoPKCS11
}
