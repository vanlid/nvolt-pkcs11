package release

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/sign"
)

// TEST-ONLY signing keys (fixed seeds; never trusted by a real build).
var (
	testReleaseKey = mustTestKey(0x11)
	testDevKey     = mustTestKey(0x22)
	testOtherKey   = mustTestKey(0x33)
)

func mustTestKey(b byte) *sign.PrivateKey {
	k, err := sign.NewKeyFromSeed(bytes.Repeat([]byte{b}, sign.SeedSize))
	if err != nil {
		panic(err)
	}
	return k
}

func trust(ks ...*sign.PrivateKey) []sign.PublicKey {
	var out []sign.PublicKey
	for _, k := range ks {
		out = append(out, k.Public())
	}
	return out
}

// editSig rewrites fields of a release.json.sig.
func editSig(t *testing.T, b []byte, f func(map[string]string)) []byte {
	t.Helper()
	var j map[string]string
	if err := json.Unmarshal(b, &j); err != nil {
		t.Fatal(err)
	}
	f(j)
	out, err := json.Marshal(j)
	if err != nil {
		t.Fatal(err)
	}
	return out
}
