package hsmtest

import "testing"

func TestCountObjectsWithID(t *testing.T) {
	// OpenSC 0.26 (hex bytes) and 0.27 (number, then hex bytes) listings.
	old := "Private Key Object; RSA\n  label:      nvolt-test\n  ID:         01\n" +
		"Public Key Object; RSA 2048 bits\n  label:      nvolt-test\n  ID:         01\n" +
		"Public Key Object; EC  EC_POINT 256 bits\n  label:      ec\n  ID:         0a\n"
	v027 := "Private Key Object; RSA\n  label:      nvolt-test\n  ID:         1 (0x01)\n" +
		"Public Key Object; RSA 2048 bits\n  label:      nvolt-test\n  ID:         1 (0x01)\n" +
		"Public Key Object; EC  EC_POINT 256 bits\n  label:      ec\n  ID:         10 (0x0A)\n" +
		"Secret Key Object; AES length 32\n  label:      ID: 01 x\n"
	for name, l := range map[string]string{"0.26": old, "0.27": v027} {
		if n := CountObjectsWithID(l, "01"); n != 2 {
			t.Errorf("%s: id 01 counted %d, want 2", name, n)
		}
		if n := CountObjectsWithID(l, "0a"); n != 1 {
			t.Errorf("%s: id 0a counted %d, want 1", name, n)
		}
		if n := CountObjectsWithID(l, "02"); n != 0 {
			t.Errorf("%s: id 02 counted %d, want 0", name, n)
		}
	}
}
