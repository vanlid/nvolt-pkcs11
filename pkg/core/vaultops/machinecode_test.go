package vaultops

import (
	"encoding/base64"
	"encoding/pem"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/model"
)

func TestMachineCodeFromRecord(t *testing.T) {
	f := p256Machine(t, "m1", true)
	der, _ := pem.Decode([]byte(f.m.PublicKey))
	ek, _ := base64.StdEncoding.DecodeString(f.m.PQ.PublicKey)
	want, err := hybrid.MachineCode(der.Bytes, model.AlgMLKEM, ek)
	if err != nil {
		t.Fatal(err)
	}
	got, err := MachineCode(f.m)
	if err != nil || got != want {
		t.Fatalf("got %q, %v; want %q", got, err, want)
	}
	// the stored fingerprint strings are not trusted: changing them changes nothing
	f.m.Fingerprint, f.m.PQ.Fingerprint = "SHA256:x", "SHA256:y"
	if got2, _ := MachineCode(f.m); got2 != want {
		t.Fatal("code depends on the stored fingerprint strings")
	}

	// classical-only record: classical key only
	r := rsaMachine(t, "r1", false)
	rder, _ := pem.Decode([]byte(r.m.PublicKey))
	wantR, _ := hybrid.MachineCode(rder.Bytes, "", nil)
	if got, err := MachineCode(r.m); err != nil || got != wantR {
		t.Fatalf("classical-only: got %q, %v; want %q", got, err, wantR)
	}
}

func TestMachineCodeRejectsBadRecords(t *testing.T) {
	cases := map[string]func(f *fixture){
		"no pem":       func(f *fixture) { f.m.PublicKey = "nope" },
		"wrong pem":    func(f *fixture) { f.m.PublicKey = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n" },
		"bad der":      func(f *fixture) { f.m.PublicKey = pemOf(t, []byte("not der")) },
		"bad pq b64":   func(f *fixture) { f.m.PQ.PublicKey = "%%%" },
		"pq alg":       func(f *fixture) { f.m.PQ.Alg = "ml-kem-1024" },
		"pq length":    func(f *fixture) { f.m.PQ.PublicKey = base64.StdEncoding.EncodeToString([]byte("short")) },
		"empty pq key": func(f *fixture) { f.m.PQ.PublicKey = "" },
	}
	for name, mutate := range cases {
		f := p256Machine(t, "m1", true)
		mutate(f)
		if c, err := MachineCode(f.m); err == nil {
			t.Errorf("%s: accepted, code %s", name, c)
		}
	}
	if _, err := MachineCode(nil); err == nil {
		t.Error("nil machine accepted")
	}
}
