package hybrid

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"regexp"
	"strings"
	"testing"
)

var codeRE = regexp.MustCompile(`^[0-9A-HJKMNP-TV-Z]{4}(-[0-9A-HJKMNP-TV-Z]{4}){4}$`)

func TestMachineFingerprintDefinition(t *testing.T) {
	der := []byte("classical-spki-der")
	ek := bytes.Repeat([]byte{7}, 1184)
	got, err := MachineFingerprint(der, "ml-kem-768", ek)
	if err != nil {
		t.Fatal(err)
	}
	// the definition, spelled out independently
	var msg []byte
	msg = append(msg, "nvolt/machine-fingerprint/v1"...)
	for _, part := range [][]byte{der, []byte("ml-kem-768"), ek} {
		msg = binary.BigEndian.AppendUint16(msg, uint16(len(part)))
		msg = append(msg, part...)
	}
	want := sha256.Sum256(msg)
	if !bytes.Equal(got, want[:]) {
		t.Fatalf("fingerprint differs from the definition")
	}
}

func TestMachineCodeDeterministicAndFormat(t *testing.T) {
	f := newP256(t)
	a, err := MachineCode(f.rec.ClassicalPub, "ml-kem-768", f.rec.PQPub)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := MachineCode(append([]byte(nil), f.rec.ClassicalPub...), "ml-kem-768", append([]byte(nil), f.rec.PQPub...))
	if a != b {
		t.Fatalf("not deterministic: %s vs %s", a, b)
	}
	if !codeRE.MatchString(a) || len(a) != MachineCodeLen {
		t.Fatalf("bad code format %q", a)
	}
}

func TestMachineCodeBothKeysMatter(t *testing.T) {
	f := newP256(t)
	g := newP256(t)
	base, _ := MachineCode(f.rec.ClassicalPub, "ml-kem-768", f.rec.PQPub)
	otherClassical, _ := MachineCode(g.rec.ClassicalPub, "ml-kem-768", f.rec.PQPub)
	otherPQ, _ := MachineCode(f.rec.ClassicalPub, "ml-kem-768", g.rec.PQPub)
	classicalOnly, _ := MachineCode(f.rec.ClassicalPub, "", nil)
	seen := map[string]string{base: "base"}
	for name, c := range map[string]string{"classical": otherClassical, "pq": otherPQ, "classical-only": classicalOnly} {
		if prev, dup := seen[c]; dup {
			t.Fatalf("changing the %s part gave the code of %s", name, prev)
		}
		seen[c] = name
	}
	// one flipped bit anywhere changes the code
	for _, i := range []int{0, len(f.rec.ClassicalPub) - 1} {
		d := append([]byte(nil), f.rec.ClassicalPub...)
		d[i] ^= 1
		if c, _ := MachineCode(d, "ml-kem-768", f.rec.PQPub); c == base {
			t.Fatalf("classical bit %d not covered", i)
		}
	}
	for _, i := range []int{0, len(f.rec.PQPub) - 1} {
		e := append([]byte(nil), f.rec.PQPub...)
		e[i] ^= 1
		if c, _ := MachineCode(f.rec.ClassicalPub, "ml-kem-768", e); c == base {
			t.Fatalf("pq bit %d not covered", i)
		}
	}
	// the alg is bound too
	if c, _ := MachineCode(f.rec.ClassicalPub, "ml-kem-1024", f.rec.PQPub); c == base {
		t.Fatal("pq alg not covered")
	}
}

func TestMachineCodeNoAmbiguousSplit(t *testing.T) {
	// moving a byte from the classical part to the pq part must change it
	a, _ := MachineCode([]byte("ab"), "x", []byte("c"))
	b, _ := MachineCode([]byte("a"), "x", []byte("bc"))
	if a == b {
		t.Fatal("length prefixes missing")
	}
}

func TestMachineCodeRejects(t *testing.T) {
	big := make([]byte, 70000)
	for name, c := range map[string]struct {
		der, pq []byte
		alg     string
	}{
		"no classical":      {nil, nil, ""},
		"pq without alg":    {[]byte("k"), []byte("p"), ""},
		"alg without pq":    {[]byte("k"), nil, "ml-kem-768"},
		"classical too big": {big, nil, ""},
		"pq too big":        {[]byte("k"), big, "ml-kem-768"},
	} {
		if _, err := MachineCode(c.der, c.alg, c.pq); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseMachineCode(t *testing.T) {
	f := newRSA(t)
	code, _ := MachineCode(f.rec.ClassicalPub, "ml-kem-768", f.rec.PQPub)
	plain := strings.ReplaceAll(code, "-", "")
	for _, in := range []string{
		code,
		strings.ToLower(code),
		plain,
		" " + strings.ReplaceAll(code, "-", " ") + " ",
		strings.ReplaceAll(strings.ReplaceAll(code, "0", "o"), "1", "l"), // Crockford aliases
		strings.ReplaceAll(code, "1", "I"),
	} {
		got, err := ParseMachineCode(in)
		if err != nil || got != code {
			t.Errorf("ParseMachineCode(%q) = %q, %v; want %q", in, got, err, code)
		}
	}
	for _, bad := range []string{
		"", plain[:19], plain + "0", "U" + plain[1:], plain[:10] + "*" + plain[11:],
		plain[:10] + "é" + plain[11:], strings.Repeat("-", 30),
	} {
		if _, err := ParseMachineCode(bad); err == nil {
			t.Errorf("ParseMachineCode(%q) accepted", bad)
		}
	}
	// the error never echoes the input
	if _, err := ParseMachineCode("SECRETSECRET"); err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Errorf("error %v", err)
	}
}

func TestMachineCodeBits(t *testing.T) {
	// 20 Crockford characters = 100 bits of the SHA-256
	sum := make([]byte, 32)
	sum[0] = 0xff
	sum[12] = 0xf0 // bits 96..99 set, bits 100.. ignored
	if c := formatMachineCode(sum); c != "ZW00-0000-0000-0000-000F" {
		t.Fatalf("got %s", c)
	}
	sum[12] = 0x0f // only bits beyond 100: not part of the code
	if c := formatMachineCode(sum); c != "ZW00-0000-0000-0000-0000" {
		t.Fatalf("got %s", c)
	}
}

func TestMachineCodeV2(t *testing.T) {
	f := newP256(t)
	ed := make([]byte, 32)
	ml := make([]byte, 1952)
	ml[0] = 1
	v1, _ := MachineCode(f.rec.ClassicalPub, "ml-kem-768", f.rec.PQPub)
	v2, err := MachineCodeV2(f.rec.ClassicalPub, "ml-kem-768", f.rec.PQPub, ed, ml)
	if err != nil || len(v2) != MachineCodeLen || v2 == v1 {
		t.Fatalf("v2 %q v1 %q %v", v2, v1, err)
	}
	ml2 := append([]byte(nil), ml...)
	ml2[1951] = 9
	if c, _ := MachineCodeV2(f.rec.ClassicalPub, "ml-kem-768", f.rec.PQPub, ed, ml2); c == v2 {
		t.Fatal("v2 does not cover the ML-DSA key")
	}
	ed2 := append([]byte(nil), ed...)
	ed2[0] = 1
	if c, _ := MachineCodeV2(f.rec.ClassicalPub, "ml-kem-768", f.rec.PQPub, ed2, ml); c == v2 {
		t.Fatal("v2 does not cover the Ed25519 key")
	}
	for _, bad := range [][]byte{nil, ed[:31]} {
		if _, err := MachineCodeV2(f.rec.ClassicalPub, "ml-kem-768", f.rec.PQPub, bad, ml); err == nil {
			t.Fatal("bad ed25519 accepted")
		}
	}
	if _, err := MachineCodeV2(f.rec.ClassicalPub, "", nil, ed, ml); err == nil {
		t.Fatal("v2 without pq key")
	}
}
