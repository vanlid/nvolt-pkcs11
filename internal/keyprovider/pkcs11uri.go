package keyprovider

import "github.com/iluxav/nvolt/pkg/core/keytags"

// The PKCS#11 URI parser is untagged (pure) so builds without a PKCS#11
// loader can still read a key source's token and id (`machine forget`
// lists them, rc2 item 26).

// parsePKCS11URI is keytags.ParsePKCS11URI (a minimal RFC7512 parser:
// token label and percent-decoded key id).
func parsePKCS11URI(uri string) (token string, id []byte, err error) {
	return keytags.ParsePKCS11URI(uri)
}

// ParsePKCS11URI exports parsePKCS11URI's parsing (token=/id= extraction with
// RFC7512 percent-decoding) so other packages can verify a URI they built
// decodes back to the token/id they intended, without duplicating the parse
// logic Enroll uses at runtime.
func ParsePKCS11URI(uri string) (token string, id []byte, err error) {
	return parsePKCS11URI(uri)
}
