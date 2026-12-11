package vault

import (
	"reflect"
	"strings"
	"testing"
)

// Review rc1 M11: one pair per -k (commas stay in the value), keys checked,
// and errors never echo a value.
func TestParseKeyValuePairs(t *testing.T) {
	got, err := ParseKeyValuePairs([]string{"DSN=host=a,port=5", "PW=abc,def", `Q="x,y"`, "SP= padded ", "E="})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"DSN": "host=a,port=5", "PW": "abc,def", "Q": `"x,y"`, "SP": " padded ", "E": ""}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%q", got)
	}
	for _, tc := range []struct{ in, want string }{
		{"supersecretnoequals", "number 2"},
		{"=supersecret", "empty key"},
		{"../../escape=supersecret", "not a valid key name"},
		{"A/B=supersecret", "not a valid key name"},
		{"X$(id)=supersecret", "not a valid key name"},
	} {
		_, err := ParseKeyValuePairs([]string{"OK=1", tc.in})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%q: %v (want %q)", tc.in, err, tc.want)
		}
		if strings.Contains(err.Error(), "supersecret") {
			t.Fatalf("error echoes a value: %v", err)
		}
	}
}
