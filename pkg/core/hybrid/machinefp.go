package hybrid

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"strings"
)

// Combined machine fingerprint (25.3, "machine QR for approving").
//
// Fingerprint above covers one key. A machine has two: the classical key
// (PKIX/SPKI DER, from the vault's machines/<id>.json public_key PEM) and,
// on hybrid machines, the ML-KEM encapsulation key (pq.public_key). A wrap
// for the machine needs both, so approving a machine must check both: the
// combined fingerprint is
//
//	SHA-256( "nvolt/machine-fingerprint/v1"
//	         || u16be(len(der))   || der
//	         || u16be(len(alg))   || alg      ("ml-kem-768"; "" classical-only)
//	         || u16be(len(pqPub)) || pqPub )  (empty classical-only)
//
// and its short readable form, the machine code, is its first 100 bits in
// Crockford base32 (0-9 A-Z without I L O U), five groups of four:
// "RVYK-WSBT-DU02-5QDS-7K3M". Every screen (`machine list`, `vault show`,
// `machine show --qr`, `machine grant`, the apps' Grant and own-machine
// screens) and the machine QR show this code. It is computed from the key
// bytes, never from the record's stored fingerprint strings, which anyone
// with push access could write.

// MachineFingerprintLabel is the domain-separation prefix of the combined
// fingerprint. A later definition (e.g. also covering signed-vault signing
// keys) gets a new label, so the two can never be confused.
const MachineFingerprintLabel = "nvolt/machine-fingerprint/v1"

// MachineFingerprintLabelV2 is the label of the combined fingerprint for
// machines in signed vaults (review 25.4 A2): it also covers the machine's
// signing public keys, so approving a machine by its code also approves the
// signing key a vouch pins:
//
//	SHA-256( "nvolt/machine-fingerprint/v2"
//	         || u16be(len(der))     || der
//	         || u16be(len(alg))     || alg      ("ml-kem-768")
//	         || u16be(len(pqPub))   || pqPub
//	         || u16be(len(ed25519)) || ed25519  (32 bytes)
//	         || u16be(len(mldsa65)) || mldsa65 ) (1952 bytes)
//
// Its machine code has the same form as v1. Unsigned vaults and machines
// without a signing block keep v1.
const MachineFingerprintLabelV2 = "nvolt/machine-fingerprint/v2"

// MachineCodeLen is the length of a formatted machine code: 20 Crockford
// base32 characters (100 bits) in five dash-separated groups of four.
const MachineCodeLen = 24

const (
	machineCodeChars = 20
	crockford        = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
)

// MachineFingerprint returns the 32-byte combined fingerprint of a
// machine's classical public key (SPKI DER) and its pq key (pqAlg, pqPub).
// A classical-only machine passes pqAlg "" and pqPub nil. Each part must be
// at most 65535 bytes; pqAlg and pqPub are both set or both empty.
func MachineFingerprint(classicalDER []byte, pqAlg string, pqPub []byte) ([]byte, error) {
	if len(classicalDER) == 0 {
		return nil, errors.New("machine fingerprint: no classical public key")
	}
	if (pqAlg == "") != (len(pqPub) == 0) {
		return nil, errors.New("machine fingerprint: pq algorithm and pq public key must both be set or both be empty")
	}
	h := sha256.New()
	h.Write([]byte(MachineFingerprintLabel))
	for _, part := range [][]byte{classicalDER, []byte(pqAlg), pqPub} {
		if len(part) > 0xffff {
			return nil, errors.New("machine fingerprint: key too long")
		}
		h.Write(binary.BigEndian.AppendUint16(nil, uint16(len(part))))
		h.Write(part)
	}
	return h.Sum(nil), nil
}

// MachineFingerprintV2 returns the v2 combined fingerprint
// (MachineFingerprintLabelV2): the classical key, the ML-KEM key and the
// machine's Ed25519 and ML-DSA-65 signing public keys. Every part is
// required.
func MachineFingerprintV2(classicalDER []byte, pqAlg string, pqPub, signEd25519, signMLDSA65 []byte) ([]byte, error) {
	if len(classicalDER) == 0 {
		return nil, errors.New("machine fingerprint: no classical public key")
	}
	if pqAlg == "" || len(pqPub) == 0 {
		return nil, errors.New("machine fingerprint v2: no pq key")
	}
	if len(signEd25519) != 32 || len(signMLDSA65) == 0 {
		return nil, errors.New("machine fingerprint v2: no signing key")
	}
	h := sha256.New()
	h.Write([]byte(MachineFingerprintLabelV2))
	for _, part := range [][]byte{classicalDER, []byte(pqAlg), pqPub, signEd25519, signMLDSA65} {
		if len(part) > 0xffff {
			return nil, errors.New("machine fingerprint: key too long")
		}
		h.Write(binary.BigEndian.AppendUint16(nil, uint16(len(part))))
		h.Write(part)
	}
	return h.Sum(nil), nil
}

// MachineCodeV2 is the machine code of MachineFingerprintV2.
func MachineCodeV2(classicalDER []byte, pqAlg string, pqPub, signEd25519, signMLDSA65 []byte) (string, error) {
	sum, err := MachineFingerprintV2(classicalDER, pqAlg, pqPub, signEd25519, signMLDSA65)
	if err != nil {
		return "", err
	}
	return formatMachineCode(sum), nil
}

// MachineCode returns the machine code (the short readable form of
// MachineFingerprint): "XXXX-XXXX-XXXX-XXXX-XXXX".
func MachineCode(classicalDER []byte, pqAlg string, pqPub []byte) (string, error) {
	sum, err := MachineFingerprint(classicalDER, pqAlg, pqPub)
	if err != nil {
		return "", err
	}
	return formatMachineCode(sum), nil
}

// formatMachineCode encodes the first 100 bits of sum (big-endian bit
// order) as 20 Crockford base32 characters in groups of four.
func formatMachineCode(sum []byte) string {
	var b strings.Builder
	for i := 0; i < machineCodeChars; i++ {
		if i > 0 && i%4 == 0 {
			b.WriteByte('-')
		}
		v := 0
		for j := 0; j < 5; j++ {
			bit := i*5 + j
			v = v<<1 | int(sum[bit/8]>>(7-bit%8)&1)
		}
		b.WriteByte(crockford[v])
	}
	return b.String()
}

// ParseMachineCode turns a typed machine code into its canonical form
// ("XXXX-XXXX-XXXX-XXXX-XXXX"). Accepted: upper or lower case, any dashes
// and spaces, and Crockford's aliases (O for 0, I and L for 1). Anything
// else, or not exactly 20 code characters, is an error that never echoes
// the input.
func ParseMachineCode(s string) (string, error) {
	var b strings.Builder
	n := 0
	for _, r := range s {
		switch {
		case r == '-' || r == ' ':
			continue
		case r >= 'a' && r <= 'z':
			r -= 'a' - 'A'
		}
		switch r {
		case 'O':
			r = '0'
		case 'I', 'L':
			r = '1'
		}
		if r > 0x7f || strings.IndexRune(crockford, r) < 0 {
			return "", errors.New("invalid machine code: use the 20 characters shown (0-9 and A-Z without U)")
		}
		if n > 0 && n%4 == 0 {
			b.WriteByte('-')
		}
		b.WriteRune(r)
		n++
		if n > machineCodeChars {
			break
		}
	}
	if n != machineCodeChars {
		return "", errors.New("invalid machine code: it has 20 characters (five groups of four)")
	}
	return b.String(), nil
}
