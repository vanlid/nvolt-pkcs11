package selfupdate

import (
	"strings"
	"testing"
)

func mustBuild(t *testing.T, base string, n, commit string) Build {
	t.Helper()
	b, err := ParseBuild(base, n, commit)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseBuild(t *testing.T) {
	b := mustBuild(t, "v1.0.25.3", "1234", "gabcdef0123")
	if b.Base != "1.0.25.3" || b.N != 1234 || b.Commit != "abcdef0123" {
		t.Fatalf("%+v", b)
	}
	if b.String() != "v1.0.25.3 (build 1234, gabcdef0)" {
		t.Fatalf("String = %q", b.String())
	}
	for _, tc := range [][3]string{
		{"dev", "1", "abcdef0"},          // local build
		{"", "1", "abcdef0"},             // unstamped
		{"1.0.25.3-rc1", "1", "abcdef0"}, // no channel in a build
		{"1.0..3", "1", "abcdef0"},
		{"1.0.25.3", "0", "abcdef0"},
		{"1.0.25.3", "-3", "abcdef0"},
		{"1.0.25.3", "012", "abcdef0"},
		{"1.0.25.3", "", "abcdef0"},
		{"1.0.25.3", "99999999999999999999", "abcdef0"},
		{"1.0.25.3", "5", "abc"},
		{"1.0.25.3", "5", "ABCDEF0"},
		{"1.0.25.3", "5", ""},
	} {
		if _, err := ParseBuild(tc[0], tc[1], tc[2]); err == nil {
			t.Errorf("ParseBuild%q accepted", tc)
		}
	}
}

func TestCompare(t *testing.T) {
	c := "abcdef0"
	order := []Build{
		mustBuild(t, "1.0.25", "900", c),
		mustBuild(t, "1.0.25.2", "5", c),
		mustBuild(t, "1.0.25.3", "7", c),
		mustBuild(t, "1.0.25.3", "8", c),
		mustBuild(t, "1.0.26", "1", c),
	}
	for i := range order {
		for j := range order {
			want := signum(i - j)
			if got := Compare(order[i], order[j]); got != want {
				t.Errorf("Compare(%s, %s) = %d, want %d", order[i], order[j], got, want)
			}
		}
	}
	if Compare(mustBuild(t, "1.0.25", "3", c), mustBuild(t, "1.0.25.0", "3", "1234567")) != 0 {
		t.Error("missing base parts must count as 0")
	}
}

func TestSameCommit(t *testing.T) {
	full := "a6e3fe5892ec631096c3614044d92bdb8ddd169c"
	if !SameCommit(full, "a6e3fe5") || !SameCommit("a6e3fe58", full) || !SameCommit(full, full) {
		t.Error("short forms of the same commit")
	}
	if SameCommit(full, "a6e3fe") || SameCommit(full, "b6e3fe5") || SameCommit("", "") {
		t.Error("too short or different")
	}
}

func TestParseTag(t *testing.T) {
	for tag, want := range map[string][2]string{
		"dev":            {"dev", ""},
		"v1.0.25.3-rc1":  {"rc", "1.0.25.3"},
		"v1.0.25.3-rc12": {"rc", "1.0.25.3"},
		"v1.0.25.3":      {"stable", "1.0.25.3"},
		"v1.0.25.2-p11":  {"stable", "1.0.25.2"},
	} {
		ch, base, ok := ParseTag(tag)
		if !ok || string(ch) != want[0] || base != want[1] {
			t.Errorf("ParseTag(%s) = %s %s %v", tag, ch, base, ok)
		}
	}
	for _, tag := range []string{"", "Dev", "v1.0.25.3-rc0", "v1.0.25.3-rc", "v1.0.25.3-dev.4.gabc", "1.0.25.3", "v1.0.25.3-beta1", "v1.0.25.3-p11-rc1"} {
		if _, _, ok := ParseTag(tag); ok {
			t.Errorf("ParseTag(%q) accepted", tag)
		}
	}
}

func TestFamilyOf(t *testing.T) {
	for path, want := range map[string]Family{
		"/usr/local/bin/pqvolt":          FamilyRelease,
		"/usr/local/bin/nvolt":           FamilyRelease,
		`C:\bin\pqvolt.exe`:              FamilyRelease,
		"/opt/PQVOLT.EXE":                FamilyRelease,
		"/home/u/bin/pqvolt-dev":         FamilyDev,
		"/home/u/bin/pqvolt-dev.exe":     FamilyDev,
		"pqvolt-dev":                     FamilyDev,
		"/usr/local/bin/../bin/./pqvolt": FamilyRelease,
	} {
		if f, err := FamilyOf(strings.ReplaceAll(path, `\`, "/")); err != nil || f != want {
			t.Errorf("FamilyOf(%s) = %s, %v", path, f, err)
		}
	}
	for _, path := range []string{"/usr/local/bin/pqvolt-linux-amd64", "/tmp/go-build/cli.test", "/bin/pqvolt-rc", "/bin/nvolt-dev"} {
		if _, err := FamilyOf(path); err == nil || !strings.Contains(err.Error(), "pqvolt-dev") {
			t.Errorf("FamilyOf(%s): %v", path, err)
		}
	}
}

func TestFollows(t *testing.T) {
	for _, tc := range []struct {
		fam     Family
		setting Channel
		c       Channel
		want    bool
	}{
		{FamilyRelease, Stable, Stable, true},
		{FamilyRelease, Stable, RC, false},
		{FamilyRelease, Stable, Dev, false},
		{FamilyRelease, RC, RC, true},
		{FamilyRelease, RC, Stable, true},
		{FamilyRelease, RC, Dev, false},
		{FamilyDev, Stable, Dev, true},
		{FamilyDev, RC, Dev, true},
		{FamilyDev, Stable, Stable, false},
		{FamilyDev, RC, RC, false},
		{"", Stable, Stable, false},
	} {
		if got := Follows(tc.fam, tc.setting, tc.c); got != tc.want {
			t.Errorf("Follows(%s, %s, %s) = %v", tc.fam, tc.setting, tc.c, got)
		}
	}
	if Effective(FamilyDev, Stable) != Dev || Effective(FamilyRelease, RC) != RC {
		t.Error("Effective")
	}
	for _, s := range []string{"stable", "rc"} {
		if _, err := ParseChannelSetting(s); err != nil {
			t.Error(err)
		}
	}
	for _, s := range []string{"dev", "", "RC", "beta"} {
		if _, err := ParseChannelSetting(s); err == nil {
			t.Errorf("setting %q accepted", s)
		}
	}
}
