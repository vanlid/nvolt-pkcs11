package keyprovider

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

// The Windows FIDO2 path policy (rc1 C4) is a pure function, tested on every
// OS: webauthn.dll by default (elevated or not); direct libfido2 only with
// NVOLT_FIDO2_DIRECT=1 AND an elevated process; anything else is refused.
func TestWindowsFIDO2Path(t *testing.T) {
	for _, c := range []struct {
		name     string
		env      string
		elevated bool
		want     fido2WinPath
		errHas   []string // non-nil: refused, the error names all of these
		asked    bool     // was elevation queried?
	}{
		{name: "default", env: "", elevated: false, want: fido2PathWebAuthn},
		{name: "default elevated", env: "", elevated: true, want: fido2PathWebAuthn},
		{name: "opt-in elevated", env: "1", elevated: true, want: fido2PathLibfido2, asked: true},
		{name: "opt-in not elevated", env: "1", elevated: false, asked: true,
			errHas: []string{fido2DirectEnv + "=1", "elevated", "Administrator", "webauthn.dll"}},
		{name: "bad value", env: "yes", elevated: true,
			errHas: []string{fido2DirectEnv, `"yes"`, "1", "elevated"}},
		{name: "zero is not off", env: "0", elevated: true, errHas: []string{fido2DirectEnv, `"0"`}},
		{name: "spaces", env: " 1", elevated: true, errHas: []string{fido2DirectEnv}},
	} {
		t.Run(c.name, func(t *testing.T) {
			asked := false
			got, err := windowsFIDO2Path(c.env, func() bool { asked = true; return c.elevated })
			if asked != c.asked {
				t.Errorf("elevation queried = %v, want %v", asked, c.asked)
			}
			if c.errHas != nil {
				if err == nil {
					t.Fatalf("got path %v, want a refusal", got)
				}
				for _, w := range c.errHas {
					if !strings.Contains(err.Error(), w) {
						t.Errorf("error %q lacks %q", err, w)
					}
				}
				var fe *fallbackError
				if errors.As(err, &fe) {
					t.Errorf("refusal is a fallbackError (--sealer auto would silently fall back): %v", err)
				}
				return
			}
			if err != nil || got != c.want {
				t.Fatalf("got %v, %v; want %v", got, err, c.want)
			}
		})
	}
}

// On Windows libfido2 (the opt-in direct path) comes only from an absolute
// LIBFIDO2_PATH: no default search, no bare name. Runs on every OS (paths
// come from the host's t.TempDir and path/filepath).
func TestLibfido2CandidatesWindows(t *testing.T) {
	_, err := libfido2Candidates("windows", "")
	if err == nil || !strings.Contains(err.Error(), libfido2EnvPath) || !strings.Contains(err.Error(), fido2DirectEnv) {
		t.Fatalf("windows without LIBFIDO2_PATH: %v, want a refusal naming both settings", err)
	}
	for _, rel := range []string{"fido2.dll", `.\fido2.dll`, "lib/fido2.dll"} {
		if _, err := libfido2Candidates("windows", rel); err == nil || !strings.Contains(err.Error(), "absolute") {
			t.Errorf("LIBFIDO2_PATH=%q: %v, want refused", rel, err)
		}
	}
	dir := t.TempDir()
	if got, err := libfido2Candidates("windows", dir); err != nil || len(got) != 1 || got[0] != filepath.Join(dir, "fido2.dll") {
		t.Errorf("LIBFIDO2_PATH dir: %v, %v", got, err)
	}
	file := filepath.Join(dir, "x", "fido2.dll")
	if got, err := libfido2Candidates("windows", file); err != nil || len(got) != 1 || got[0] != file {
		t.Errorf("LIBFIDO2_PATH file: %v, %v", got, err)
	}
	if h := libfido2InstallHint("windows"); !strings.Contains(h, "LIBFIDO2_PATH") || !strings.Contains(h, fido2DirectEnv) {
		t.Errorf("windows install hint: %q", h)
	}
}
