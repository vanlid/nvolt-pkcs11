package hybrid

import "testing"

// FuzzParseMachineCode: an accepted code is canonical and parses to itself.
func FuzzParseMachineCode(f *testing.F) {
	for _, s := range []string{"RVYK-WSBT-DU02-5QDS-7K3M", "rvyk wsbt du02 5qds 7k3m", "OIL0-0000-0000-0000-0000", "x"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		c, err := ParseMachineCode(s)
		if err != nil {
			return
		}
		if len(c) != MachineCodeLen {
			t.Fatalf("%q -> %q", s, c)
		}
		if c2, err := ParseMachineCode(c); err != nil || c2 != c {
			t.Fatalf("not canonical: %q -> %q %v", c, c2, err)
		}
	})
}
