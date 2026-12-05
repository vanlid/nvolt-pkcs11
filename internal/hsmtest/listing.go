package hsmtest

import "strings"

// CountObjectsWithID counts the objects with CKA_ID idHex (lowercase or
// uppercase hex, e.g. "01") in a `pkcs11-tool --list-objects` listing.
//
// pkcs11-tool prints the ID line in two formats: OpenSC up to 0.26 prints
// the hex bytes ("ID:         01"); OpenSC 0.27 prints the value as a
// number followed by its hex bytes ("ID:         1 (0x01)"). Both are
// accepted, so the tests do not depend on the OpenSC version installed
// (Homebrew on the macOS runners moved to 0.27 first).
func CountObjectsWithID(listing, idHex string) int {
	want := strings.ToLower(idHex)
	n := 0
	for _, line := range strings.Split(listing, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || f[0] != "ID:" {
			continue
		}
		got := f[1]
		if len(f) == 3 && strings.HasPrefix(f[2], "(0x") && strings.HasSuffix(f[2], ")") {
			got = strings.TrimSuffix(strings.TrimPrefix(f[2], "(0x"), ")")
		} else if len(f) != 2 {
			continue
		}
		if strings.ToLower(got) == want {
			n++
		}
	}
	return n
}
