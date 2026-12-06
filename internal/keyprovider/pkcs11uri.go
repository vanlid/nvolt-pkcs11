package keyprovider

import (
	"fmt"
	"net/url"
	"strings"
)

// The PKCS#11 URI parser is untagged (pure) so builds without a PKCS#11
// loader can still read a key source's token and id (`machine forget`
// lists them, rc2 item 26).

// parsePKCS11URI is a minimal RFC7512 parser extracting the token label and the
// percent-decoded key id. It intentionally supports only the attributes nvolt
// needs (token, id) and adds no dependency.
func parsePKCS11URI(uri string) (token string, id []byte, err error) {
	rest, ok := strings.CutPrefix(uri, "pkcs11:")
	if !ok {
		return "", nil, fmt.Errorf("not a pkcs11 URI: %q", uri)
	}
	for _, part := range strings.Split(rest, ";") {
		key, val, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		switch key {
		case "token":
			token, err = url.PathUnescape(val)
			if err != nil {
				return "", nil, fmt.Errorf("pkcs11 URI token=: %w", err)
			}
		case "id":
			dec, derr := url.PathUnescape(val)
			if derr != nil {
				return "", nil, fmt.Errorf("pkcs11 URI id=: %w", derr)
			}
			id = []byte(dec)
		}
	}
	if token == "" {
		return "", nil, fmt.Errorf("pkcs11 URI missing token=: %q", uri)
	}
	if len(id) == 0 {
		return "", nil, fmt.Errorf("pkcs11 URI missing id=: %q", uri)
	}
	return token, id, nil
}

// ParsePKCS11URI exports parsePKCS11URI's parsing (token=/id= extraction with
// RFC7512 percent-decoding) so other packages can verify a URI they built
// decodes back to the token/id they intended, without duplicating the parse
// logic Enroll uses at runtime.
func ParsePKCS11URI(uri string) (token string, id []byte, err error) {
	return parsePKCS11URI(uri)
}
