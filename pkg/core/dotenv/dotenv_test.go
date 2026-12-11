package dotenv

import (
	"os"
	"os/exec"
	"path/filepath"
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
	got, err := Format(map[string]string{
		"B":     "plain",
		"A":     "has space",
		"C":     `quote"inside`,
		"D":     "",
		"E":     `back\slash`,
		"F_1.x": "it's",
		"G":     "postgres://u:p@h:5/db?x=1",
	})
	if err != nil {
		t.Fatal(err)
	}
	want := "A='has space'\nB=plain\nC='quote\"inside'\nD=\nE='back\\slash'\nF_1.x='it'\\''s'\nG='postgres://u:p@h:5/db?x=1'\n"
	if got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
	if s, err := Format(nil); s != "" || err != nil {
		t.Fatal("empty map")
	}
}

// Review rc1 M7: a key that is no plain shell word is refused, not written.
func TestFormatRefusesBadKeys(t *testing.T) {
	for _, k := range []string{"X$(touch pwned)", "A B", "A;B", "1A", "-A", ".A", "A\nB", "A=B", "", "K`id`"} {
		if _, err := Format(map[string]string{k: "v", "OK": "secretvalue"}); err == nil {
			t.Fatalf("key %q accepted", k)
		} else if strings.Contains(err.Error(), "secretvalue") {
			t.Fatalf("error echoes a value: %v", err)
		}
	}
}

// Every value survives Format then Parse, including quotes, backslashes,
// newlines (no extra key can be injected) and shell syntax.
func TestRoundTrip(t *testing.T) {
	in := map[string]string{
		"A": "x y", "B": "plain", "C": "", "D": "a=b", "E": "tab\there",
		"F": "it's", "G": `"dq"`, "H": `back\slash\'`, "I": "'", "J": "''",
		"K": "line1\nINJECTED=evil", "L": "trailing \n\n", "M": "$(touch pwned) `id` ${HOME}",
		"N": "  padded  ", "O": "\nleading newline", "P": "cr\r\nlf", "Q": "# not a comment",
		"R": "'\nB2='x", "S": "x'\\''y", "T": "~/x", "U": "plain-1.2:3@h/x%+,", "V": "=lead", "W": "a*b?c[d]",
	}
	text, err := Format(in)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseMap(strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, in) {
		t.Fatalf("%q != %q", got, in)
	}
}

// Format's output is safe to source in a POSIX shell: nothing is executed
// or expanded, and the shell sees the same values.
func TestFormatSafeToSource(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	dir := t.TempDir()
	marker := filepath.Join(dir, "pwned")
	in := map[string]string{
		"A": "$(touch " + marker + ")",
		"B": "`touch " + marker + "`",
		"C": "x'; touch " + marker + "; '",
		"D": "line1\ntouch " + marker,
		"E": "${HOME}\\$",
		"F": "~root",
		"G": "plain-1.2:3@h/x%+,=",
	}
	text, err := Format(in)
	if err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(dir, "env")
	if err := os.WriteFile(f, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(sh, "-c", `. "$1" && printf '%s\0' "$A" "$B" "$C" "$D" "$E" "$F" "$G"`, "sh", f).Output()
	if err != nil {
		t.Fatalf("source: %v", err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("sourcing the .env ran a command")
	}
	got := strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00")
	want := []string{in["A"], in["B"], in["C"], in["D"], in["E"], in["F"], in["G"]}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("shell saw %q, want %q", got, want)
	}
}

func TestParseSingleQuoted(t *testing.T) {
	got, err := ParseMap(strings.NewReader("A='multi\nline'\nB='it'\\''s'  \nC='x' \r\nD=after\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"A": "multi\nline", "B": "it's", "C": "x", "D": "after"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%q", got)
	}
	// Malformed or unterminated single quotes are errors naming the line
	// where the value starts, never the text.
	for _, tc := range []struct{ in, want string }{
		{"A=1\nB='supersecret", "line 2"},
		{"B='supersecret'junk", "line 1"},
		{"B='super'secret'", "line 1"},
		{"A=1\nB='super\nsecret\n", "line 2"},
	} {
		_, err := Parse(strings.NewReader(tc.in))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%q: %v (want %q)", tc.in, err, tc.want)
		}
		if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "super") {
			t.Fatalf("error echoes the input: %v", err)
		}
	}
}

func TestParseRefusesBadKeys(t *testing.T) {
	for _, line := range []string{"X$(id)=supersecret", "A B=supersecret", "1A=supersecret", "-A=supersecret", "A;B=supersecret"} {
		_, err := Parse(strings.NewReader("OK=1\n" + line + "\n"))
		if err == nil || !strings.Contains(err.Error(), "line 2") {
			t.Fatalf("%q: %v", line, err)
		}
		if strings.Contains(err.Error(), "supersecret") {
			t.Fatalf("error echoes the input: %v", err)
		}
	}
}
