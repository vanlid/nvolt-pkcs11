package cli

import (
	"strings"
	"testing"
)

// Review focus 1: every write command on a signed vault leaves a vault in
// which every file verifies (no unsigned file written anywhere).
func TestNoUnsignedWriteInSignedVault(t *testing.T) {
	forBoth(t, func(t *testing.T, org bool) {
		f := newSignedFixture(t, org)
		step := func(name string, run func() (string, error)) {
			t.Helper()
			out, err := run()
			if err != nil {
				t.Fatalf("%s: %v\n%s", name, err, out)
			}
			f.gitPull()
			for _, p := range f.problems() {
				if p.Kind == "unverified" {
					t.Fatalf("after %s: %+v", name, p)
				}
			}
		}
		step("push (new env)", func() (string, error) { return f.push("prod", "A=1", "B=2") })
		step("push", func() (string, error) { return f.push("prod", "C=3") })
		f.joinOther()
		step("grant (vouch)", func() (string, error) { return f.grant("", f.other.mi.ID, "prod", true, false) })
		step("sync", func() (string, error) { return captureStdout(func() error { return runSync(false, "prod", true) }) })
		step("sync --rotate", func() (string, error) { return captureStdout(func() error { return runSync(true, "prod", false) }) })
		step("rotate", func() (string, error) { return rotate(t, "", "prod", false) })
		step("push staging", func() (string, error) { return f.push("staging", "S=1") })
		step("machine rm --no-rotate", func() (string, error) { return f.rm(true, f.other.mi.ID) })
		step("rotate --all-envs", func() (string, error) { return rotate(t, "", "", true) })
		f.as(f.other) // the removed machine publishes its file again (join)
		step("join after removal", func() (string, error) { return f.join("", initOpts{}) })
		f.as(f.laptop)
		step("grant --readmit", func() (string, error) { return f.grant("", f.other.mi.ID, "prod", true, true) })
		step("machine rm", func() (string, error) { return f.rm(false, f.other.mi.ID) })
		step("machine upgrade --force", func() (string, error) { return upgrade(t, "auto", true) })
		step("vault verify --fix", func() (string, error) {
			return captureStdout(func() error { return runVaultVerify(true, true) })
		})
		step("vault policy --min-scheme hybrid", func() (string, error) {
			return captureStdout(func() error { return runVaultPolicy("hybrid", true, false, false) })
		})
		for name, run := range map[string]func() error{
			"machine add":                  func() error { return runMachineAdd("ci", machineAddSource{}) },
			"vault policy --min-scheme v1": func() error { return runVaultPolicy("v1", true, false, false) },
			"vault policy --signed":        func() error { return runVaultPolicy("", false, true, true) },
		} {
			if _, err := captureStdout(run); err == nil {
				t.Errorf("%s must be refused in a signed vault", name)
			}
		}
		for _, p := range f.problems() {
			if p.Kind == "unverified" || p.Kind == "stale-key" {
				t.Fatalf("final: %+v", p)
			}
		}
		out, err := f.pullOut("prod")
		if err != nil || !strings.Contains(out, "C='3'") {
			t.Fatalf("final pull: %v\n%s", err, out)
		}
	})
}

// Review focus 5: one unseal per write command.
func TestSignedWritesUnsealOnce(t *testing.T) {
	f := newSignedFixture(t, false)
	f.seedEnv("prod", map[string]string{"A": "1"})
	f.joinOther()
	cases := []struct {
		name string
		run  func() (string, error)
	}{
		{"grant", func() (string, error) { return f.grant("", f.other.mi.ID, "prod", true, false) }},
		{"sync", func() (string, error) { return captureStdout(func() error { return runSync(false, "prod", false) }) }},
		{"rotate", func() (string, error) { return rotate(t, "", "prod", false) }},
		{"machine rm", func() (string, error) { return f.rm(false, f.other.mi.ID) }},
	}
	for _, c := range cases {
		n := countUnseals(t)
		if out, err := c.run(); err != nil {
			t.Fatalf("%s: %v\n%s", c.name, err, out)
		}
		if *n != 1 {
			t.Errorf("%s unsealed %d times, want 1", c.name, *n)
		}
	}
}
