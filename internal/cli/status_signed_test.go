package cli

import (
	"strings"
	"testing"
)

func TestStatusSignedVault(t *testing.T) {
	f := newSignedFixture(t, false)
	f.seedEnv("prod", map[string]string{"A": "1"})
	f.memberOther("prod")
	if out, err := f.rm(true, f.other.mi.ID); err != nil {
		t.Fatalf("rm --no-rotate: %v\n%s", err, out)
	}
	out, err := captureStdout(runStatus)
	if err != nil {
		t.Fatalf("status: %v\n%s", err, out)
	}
	for _, want := range []string{"min_scheme hybrid, signed", "v3", "Rotation pending: prod: removed " + f.other.mi.ID} {
		if !strings.Contains(out, want) {
			t.Fatalf("status lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "do not parse") {
		t.Fatalf("status mis-reads signed wraps:\n%s", out)
	}
}
