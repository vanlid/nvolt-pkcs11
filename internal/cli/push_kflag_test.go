package cli

import (
	"reflect"
	"testing"

	"github.com/spf13/pflag"
)

// Review rc1 M11: -k is a string array, so pflag never splits a value on
// commas or parses quotes in it (and never echoes it in a CSV error).
func TestPushKeyFlagKeepsCommas(t *testing.T) {
	f := pushCmd.Flags().Lookup("key")
	if f == nil || f.Value.Type() != "stringArray" {
		t.Fatalf("-k flag type = %v", f)
	}
	fs := pflag.NewFlagSet("push", pflag.ContinueOnError)
	fs.StringArrayP("key", "k", nil, f.Usage)
	if err := fs.Parse([]string{"-k", "DSN=host=a,port=5", "-k", `PW="a,b`, "-k", "X=1"}); err != nil {
		t.Fatal(err)
	}
	got, _ := fs.GetStringArray("key")
	if want := []string{"DSN=host=a,port=5", `PW="a,b`, "X=1"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("%q", got)
	}
}
