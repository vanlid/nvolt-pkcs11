package canon

import (
	"strings"
	"testing"
)

// accepted is the table of inputs Canonical accepts, with their canonical form.
var accepted = []struct{ in, out string }{
	{`{"b":1, "a":{"d":[1,"x"],"c":null}}`, `{"a":{"c":null,"d":[1,"x"]},"b":1}`},
	{" \n\t{ \"z\" : true , \"y\" : false }\n ", `{"y":false,"z":true}`},
	{`[]`, `[]`},
	{`{}`, `{}`},
	{`"x"`, `"x"`},
	{`0`, `0`},
	{`-1`, `-1`},
	{`9007199254740991`, `9007199254740991`},
	{`-9007199254740991`, `-9007199254740991`},
	{`{"B":1,"a":2,"A":3,"_":4,"aa":5,"":6}`, `{"":6,"A":3,"B":1,"_":4,"a":2,"aa":5}`},
	{`[{"b":[],"a":{}},null]`, `[{"a":{},"b":[]},null]`},
	{`"\u0007é/<>"`, "\"\\u0007é/<>\""},
	{`"\/\u00e9\u001F\b\f\n\r\t\"\\\u007f&"`, "\"/é\\u001f\\b\\f\\n\\r\\t\\\"\\\\\u007f&\""},
	{`"\ud83d\ude00"`, "\"\U0001F600\""},
	{`"\u2028"`, "\"\u2028\""},
}

func TestCanonicalSortsAndCompacts(t *testing.T) {
	for _, c := range accepted {
		got, err := Canonical([]byte(c.in))
		if err != nil {
			t.Fatalf("%s: %v", c.in, err)
		}
		if string(got) != c.out {
			t.Fatalf("%s:\n got %s\nwant %s", c.in, got, c.out)
		}
	}
}

func TestCanonicalEscapes(t *testing.T) {
	got, err := Canonical([]byte(`"\u0007é/<>"`))
	if err != nil {
		t.Fatal(err)
	}
	if want := "\"\\u0007\u00e9/<>\""; string(got) != want {
		t.Fatalf("got %s want %s", got, want)
	}
}

var rejected = []struct{ in, err string }{
	{`{"a":1,"a":2}`, `canon: duplicate key "a"`},
	{`{"x":{"a":1,"b":2,"a":3}}`, `canon: duplicate key "a"`},
	{`1.5`, `canon: unsupported number "1.5"`},
	{`1e3`, `canon: unsupported number "1e3"`},
	{`1E3`, `canon: unsupported number "1E3"`},
	{`[1.0]`, `canon: unsupported number "1.0"`},
	{`-0`, `canon: unsupported number "-0"`},
	{`9007199254740992`, `canon: unsupported number "9007199254740992"`},
	{`9007199254740993`, `canon: unsupported number "9007199254740993"`},
	{`-9007199254740992`, `canon: unsupported number "-9007199254740992"`},
	{`99999999999999999999999`, `canon: unsupported number "99999999999999999999999"`},
	{"\"\xff\"", `canon: invalid UTF-8`},
	{"{\"a\":\"\xc3\x28\"}", `canon: invalid UTF-8`},
	{`"\ud800"`, `canon: invalid UTF-8`},
	{`"\udc00x"`, `canon: invalid UTF-8`},
	{`"\ud800\u0041"`, `canon: invalid UTF-8`},
	{`{"é":1}`, `canon: non-ASCII object key`},
	{`{"\u00e9":1}`, `canon: non-ASCII object key`},
	{`{} {}`, `canon: trailing data`},
	{`{}x`, `canon: trailing data`},
	{`01`, `canon: trailing data`},
	{`[01]`, ``},
	{``, ``},
	{`{"a":}`, ``},
	{`[1,]`, ``},
	{`{"a" 1}`, ``},
	{`{1:2}`, ``},
	{`nul`, ``},
	{`NaN`, ``},
	{`+1`, ``},
	{"\"a\tb\"", ``},
	{"\"a\x00b\"", ``},
	{`[1 2]`, ``},
	{`{"a":1 "b":2}`, ``},
	{`[,1]`, ``},
	{`{,}`, ``},
	{`]`, ``},
	{`[}`, ``},
	{`1.`, ``},
	{`"\x"`, ``},
	{`"\u12"`, ``},
	{"\ufeff{}", ``},
}

func TestCanonicalRejects(t *testing.T) {
	for _, c := range rejected {
		_, err := Canonical([]byte(c.in))
		if err == nil {
			t.Fatalf("%q accepted", c.in)
		}
		if !strings.HasPrefix(err.Error(), "canon: ") {
			t.Fatalf("%q: error %q lacks the package prefix", c.in, err)
		}
		if c.err != "" && err.Error() != c.err {
			t.Fatalf("%q: got %q want %q", c.in, err, c.err)
		}
	}
}

func TestCanonicalRejectsDeepNesting(t *testing.T) {
	in := strings.Repeat("[", MaxDepth+1) + strings.Repeat("]", MaxDepth+1)
	if _, err := Canonical([]byte(in)); err == nil {
		t.Fatal("deep nesting accepted")
	}
	ok := strings.Repeat("[", MaxDepth) + strings.Repeat("]", MaxDepth)
	if _, err := Canonical([]byte(ok)); err != nil {
		t.Fatalf("depth %d: %v", MaxDepth, err)
	}
}

func TestCanonicalIdempotent(t *testing.T) {
	for _, c := range accepted {
		once, err := Canonical([]byte(c.in))
		if err != nil {
			t.Fatal(err)
		}
		twice, err := Canonical(once)
		if err != nil {
			t.Fatal(err)
		}
		if string(once) != string(twice) {
			t.Fatalf("%s: %s != %s", c.in, once, twice)
		}
	}
}

func TestWithoutRemovesMembers(t *testing.T) {
	in := `{"sig":{"signer":"m1","ed25519":"AA=="},"a":1,"env_sig":{"x":[1]}}`
	got, err := Without([]byte(in), "sig", "env_sig")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != `{"a":1}` {
		t.Fatalf("got %s", got)
	}
	got, err = Without([]byte(`{"b":2,"a":1}`), "sig", "root_sig")
	if err != nil || string(got) != `{"a":1,"b":2}` {
		t.Fatalf("absent members: %s %v", got, err)
	}
	// Only top-level members are removed.
	got, err = Without([]byte(`{"x":{"sig":1}}`), "sig")
	if err != nil || string(got) != `{"x":{"sig":1}}` {
		t.Fatalf("nested: %s %v", got, err)
	}
	for _, bad := range []string{`[]`, `"x"`, `1`, `null`} {
		if _, err := Without([]byte(bad), "sig"); err == nil || err.Error() != "canon: not a JSON object" {
			t.Fatalf("%s: %v", bad, err)
		}
	}
	if _, err := Without([]byte(`{"a":1,"a":1}`)); err == nil {
		t.Fatal("duplicate key accepted by Without")
	}
}

func TestIndentPutsLastAtEnd(t *testing.T) {
	in := `{"sig":{"b":1,"a":[]},"z":[1,{"y":"é"}],"env_sig":{},"a":"x","sigs":[]}`
	got, err := Indent([]byte(in), "sigs", "sig", "env_sig", "root_sig")
	if err != nil {
		t.Fatal(err)
	}
	want := `{
  "a": "x",
  "z": [
    1,
    {
      "y": "é"
    }
  ],
  "sigs": [],
  "sig": {
    "a": [],
    "b": 1
  },
  "env_sig": {}
}
`
	if string(got) != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	// No "last" members: plain canonical order.
	got, err = Indent([]byte(`{"b":1,"a":2}`))
	if err != nil || string(got) != "{\n  \"a\": 2,\n  \"b\": 1\n}\n" {
		t.Fatalf("got %q %v", got, err)
	}
	got, err = Indent([]byte(`[]`), "sig")
	if err != nil || string(got) != "[]\n" {
		t.Fatalf("got %q %v", got, err)
	}
}

func TestIndentRoundTrip(t *testing.T) {
	for _, c := range accepted {
		ind, err := Indent([]byte(c.in), "a", "b")
		if err != nil {
			t.Fatal(err)
		}
		back, err := Canonical(ind)
		if err != nil {
			t.Fatalf("%s: %v", ind, err)
		}
		if string(back) != c.out {
			t.Fatalf("%s: %s != %s", c.in, back, c.out)
		}
	}
	if _, err := Indent([]byte(`{"a":1.5}`)); err == nil {
		t.Fatal("Indent accepted a float")
	}
}
