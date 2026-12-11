package dotenv

import (
	"reflect"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	in := strings.Join([]string{
		"# a comment",
		"",
		"   ",
		"PLAIN=value",
		"  SPACED  =  padded value  ",
		`DQ="double quoted"`,
		`SQ='single quoted'`,
		`MIXED="'both'"`,
		`INNER=a"b'c`,
		"export EXPORTED=yes",
		"export\tTABBED=tab",
		"exportNOT=kept",
		"export=just-a-key",
		"EQ=a=b=c",
		"EMPTY=",
		`QEMPTY=""`,
		"HASH=a # not a comment",
		"  # indented comment",
		"WIN=crlf\r",
		"PLAIN=later wins",
	}, "\n")
	got, err := Parse(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	want := []Entry{
		{"PLAIN", "later wins"},
		{"SPACED", "padded value"},
		{"DQ", "double quoted"},
		{"SQ", "single quoted"},
		{"MIXED", "both"},
		{"INNER", `a"b'c`},
		{"EXPORTED", "yes"},
		{"TABBED", "tab"},
		{"exportNOT", "kept"},
		{"export", "just-a-key"},
		{"EQ", "a=b=c"},
		{"EMPTY", ""},
		{"QEMPTY", ""},
		{"HASH", "a # not a comment"},
		{"WIN", "crlf"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
	m, err := ParseMap(strings.NewReader(in))
	if err != nil || len(m) != len(want) || m["PLAIN"] != "later wins" {
		t.Fatalf("map %v %v", m, err)
	}
}

func TestParseErrorsNeverEchoTheLine(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"A=1\nsupersecretvalue\n", "line 2"},
		{"=supersecretvalue", "empty key at line 1"},
		{"export =supersecretvalue", "empty key at line 1"},
		{"A=" + strings.Repeat("s", maxLine+10), "longer than"},
	} {
		_, err := Parse(strings.NewReader(tc.in))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%q: %v (want %q)", tc.in[:min(len(tc.in), 30)], err, tc.want)
		}
		if strings.Contains(err.Error(), "supersecret") || strings.Contains(err.Error(), "sss") {
			t.Fatalf("error echoes the input: %v", err)
		}
	}
	if es, err := Parse(strings.NewReader("")); err != nil || len(es) != 0 {
		t.Fatalf("empty: %v %v", es, err)
	}
}

func TestFormat(t *testing.T) {
	got := Format(map[string]string{
		"B":     "plain",
		"A":     "has space",
		"C":     `quote"inside`,
		"D":     "",
		"E":     `back\slash`,
		"F_1.x": "it's",
	})
	want := "A=\"has space\"\nB=plain\nC=\"quote\\\"inside\"\nD=\nE=\"back\\slash\"\nF_1.x=\"it's\"\n"
	if got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
	if Format(nil) != "" {
		t.Fatal("empty map")
	}
}

// Values without quotes, backslashes or newlines survive Format then Parse.
func TestRoundTrip(t *testing.T) {
	in := map[string]string{"A": "x y", "B": "plain", "C": "", "D": "a=b", "E": "tab\there"}
	got, err := ParseMap(strings.NewReader(Format(in)))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, in) {
		t.Fatalf("%q != %q", got, in)
	}
}
