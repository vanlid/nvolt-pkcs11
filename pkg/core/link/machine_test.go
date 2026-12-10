package link

import (
	"strings"
	"testing"
)

const code = "PX2W-YMBW-CDFX-KMH8-YBF0"

func TestMachineRoundTrip(t *testing.T) {
	for _, in := range []Machine{
		{ID: "m-ipad-RvyikWs", Code: code},
		{ID: "wvanl-pixel-10-Ab+_9xZ", Code: code},
		{ID: "m-Willys Mac mini-abc", Code: code}, // spaces are URL-encoded
		{ID: "m-café-abcdefg", Code: code},        // UTF-8 names
		{ID: "ci-server-x", Code: code, VaultID: testVaultID(t)},
	} {
		uri, err := EncodeMachine(in)
		if err != nil {
			t.Fatalf("EncodeMachine(%+v): %v", in, err)
		}
		if !strings.HasPrefix(uri, MachinePrefix+"id=") {
			t.Fatalf("EncodeMachine = %q", uri)
		}
		got, err := ParseMachine(uri)
		if err != nil || got != in {
			t.Fatalf("round trip %+v: %+v, %v (uri %q)", in, got, err, uri)
		}
	}
	uri, _ := EncodeMachine(Machine{ID: "m-ipad-RvyikWs", Code: code})
	if want := "nvolt://machine?id=m-ipad-RvyikWs&fp=" + code; uri != want {
		t.Fatalf("EncodeMachine = %q, want %q", uri, want)
	}
	// small: well under the ~120 bytes the ruling allows
	if len(uri) > 120 {
		t.Fatalf("payload %d bytes", len(uri))
	}
}

func TestEncodeMachineNormalizesCode(t *testing.T) {
	uri, err := EncodeMachine(Machine{ID: "a-b", Code: strings.ToLower(strings.ReplaceAll(code, "-", ""))})
	if err != nil || !strings.HasSuffix(uri, "&fp="+code) {
		t.Fatalf("%q, %v", uri, err)
	}
	for _, bad := range []Machine{
		{ID: "", Code: code},
		{ID: "a/b", Code: code},
		{ID: "a..b", Code: code},
		{ID: "a\nb", Code: code},
		{ID: "a-b", Code: ""},
		{ID: "a-b", Code: "XXXX"},
		{ID: "a-b", Code: code, VaultID: "bad vault"},
		{ID: strings.Repeat("a", 129), Code: code},
	} {
		if s, err := EncodeMachine(bad); err == nil {
			t.Errorf("EncodeMachine(%+v) = %q, want an error", bad, s)
		}
	}
}

func TestParseMachineValid(t *testing.T) {
	for _, uri := range []string{
		"nvolt://machine?id=m-ipad-RvyikWs&fp=" + code,
		"nvolt://machine?fp=" + code + "&id=m-ipad-RvyikWs",
		"  nvolt://machine?id=m-ipad-RvyikWs&fp=" + code + "\n",
		"nvolt://machine?id=m%2Dipad%2DRvyikWs&fp=" + code,
	} {
		m, err := ParseMachine(uri)
		if err != nil || m != (Machine{ID: "m-ipad-RvyikWs", Code: code}) {
			t.Errorf("ParseMachine(%q) = %+v, %v", uri, m, err)
		}
	}
	vid := testVaultID(t)
	m, err := ParseMachine("nvolt://machine?id=x-y&fp=" + code + "&vault=" + vid)
	if err != nil || m.VaultID != vid {
		t.Errorf("vault: %+v, %v", m, err)
	}
}

func TestParseMachineRejects(t *testing.T) {
	ok := "id=m-ipad-RvyikWs&fp=" + code
	for _, uri := range []string{
		"",
		"nvolt://machine?",
		"nvolt://machine",
		"NVOLT://machine?" + ok,
		"nvolt://MACHINE?" + ok,
		"nvolt://machine/?" + ok,
		"nvolt://user@machine?" + ok,
		"nvolt://machine?" + ok + "#x",
		"nvolt://machine?" + ok + ";x=1",
		"nvolt://machine?" + ok + "&token=ghp_abc", // unknown parameter
		"nvolt://machine?" + ok + "&id=other",      // repeated
		"nvolt://machine?" + ok + "&fp=" + code,    // repeated
		"nvolt://machine?id=m-ipad-RvyikWs",        // no fp
		"nvolt://machine?fp=" + code,               // no id
		"nvolt://machine?id=&fp=" + code,           // empty id
		"nvolt://machine?id=a%2Fb&fp=" + code,      // path separator
		"nvolt://machine?id=..&fp=" + code,         // dot-dot
		"nvolt://machine?id=a%5Cb&fp=" + code,      // backslash
		"nvolt://machine?id=a%00b&fp=" + code,      // control
		"nvolt://machine?id=a%0Ab&fp=" + code,      // newline
		"nvolt://machine?id=%FF%FE&fp=" + code,     // not UTF-8
		"nvolt://machine?id=" + strings.Repeat("a", 129) + "&fp=" + code,
		"nvolt://machine?id=a-b&fp=" + strings.ToLower(code), // not canonical
		"nvolt://machine?id=a-b&fp=" + strings.ReplaceAll(code, "-", ""),
		"nvolt://machine?id=a-b&fp=PX2W-YMBW-CDFX-KMH8-YBFU",
		"nvolt://machine?id=a-b&fp=PX2W-YMBW-CDFX-KMH8",
		"nvolt://machine?id=a-b&fp=" + code + "&vault=",
		"nvolt://machine?id=a-b&fp=" + code + "&vault=a%2Fb",
		"nvolt://machine?id=a b&fp=" + code, // raw space
		"nvolt://machine?id=a-b&fp=" + code + strings.Repeat("&vault=x", 100),
		"nvolt://add?repo=https://github.com/org/repo",
		"https://example.com/?" + ok,
	} {
		if m, err := ParseMachine(uri); err == nil {
			t.Errorf("ParseMachine(%q) = %+v, want an error", uri, m)
		}
	}
}

// A machine QR scanned where a repo link is expected (and the other way
// round) says what it is.
func TestCrossKindErrors(t *testing.T) {
	_, err := Parse("nvolt://machine?id=a-b&fp=" + code)
	if err == nil || !strings.Contains(err.Error(), "machine QR") {
		t.Errorf("Parse(machine) err = %v", err)
	}
	_, err = ParseMachine("nvolt://add?repo=https://github.com/org/repo&token=" + tok)
	if err == nil || !strings.Contains(err.Error(), "repo link") || strings.Contains(err.Error(), tok) {
		t.Errorf("ParseMachine(add) err = %v", err)
	}
}

func FuzzParseMachine(f *testing.F) {
	f.Add("nvolt://machine?id=m-ipad-RvyikWs&fp=" + code)
	f.Add("nvolt://machine?id=a%2Fb&fp=" + code + "&vault=x")
	f.Fuzz(func(t *testing.T, s string) {
		m, err := ParseMachine(s)
		if err != nil {
			return
		}
		// whatever parses re-encodes to something that parses to the same
		uri, err := EncodeMachine(m)
		if err != nil {
			t.Fatalf("parsed %+v does not encode: %v", m, err)
		}
		m2, err := ParseMachine(uri)
		if err != nil || m2 != m {
			t.Fatalf("re-parse %+v != %+v (%v)", m2, m, err)
		}
	})
}
