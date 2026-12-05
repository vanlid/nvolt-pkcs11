//go:build linux && pkcs11

package pkcs11

import (
	"errors"
	"runtime"
	"strings"
	"testing"
)

// TestSwtpmStrictTemplates: wolfPKCS11 2.2 rejects a C_GenerateKey template
// whose CKA_CLASS / CKA_KEY_TYPE do not match the mechanism. nvolt's own
// templates are consistent (aesKeyAttrs: CKO_SECRET_KEY + CKK_AES for
// CKM_AES_KEY_GEN; the RSA key pair templates carry no class/key type at all),
// so they keep working; the mismatched one must be refused, and refused as a
// template error, not silently accepted.
func TestSwtpmStrictTemplates(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	m, label, pin := swtpmToken(t)
	sess, _, _ := swtpmRSAKey(t, m, label, pin, []byte{0x51})

	// Session objects (CKA_TOKEN=false): nothing persists on the token.
	sessionKey := func(label string, class uintptr) []attr {
		attrs := aesKeyAttrs(label, 256)
		for i := range attrs {
			switch attrs[i].typ {
			case CKA_CLASS:
				attrs[i].val = encodeCKULong(class)
			case CKA_TOKEN:
				attrs[i].val = []byte{0x00}
			}
		}
		return attrs
	}
	bad := sessionKey("nvolt-swtpm-bad-class", CKO_PRIVATE_KEY)
	if obj, err := sess.generateSecretKey(bad, 256); err == nil {
		t.Fatalf("C_GenerateKey(AES) with CKA_CLASS=CKO_PRIVATE_KEY accepted (object %d)", obj)
	} else {
		t.Logf("mismatched class: %v", err)
		if !errors.Is(err, ErrMechanismUnsupported) && !strings.Contains(err.Error(), "CKR_") {
			t.Fatalf("unexpected error shape: %v", err)
		}
	}

	good := sessionKey("nvolt-swtpm-good-class", CKO_SECRET_KEY)
	if _, err := sess.generateSecretKey(good, 256); err != nil {
		t.Fatalf("nvolt's AES template rejected: %v", err)
	}
}
