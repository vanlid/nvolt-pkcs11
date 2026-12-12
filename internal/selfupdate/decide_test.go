package selfupdate

import (
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/release"
)

func TestFamilyOf(t *testing.T) {
	for path, want := range map[string]release.Family{
		"/usr/local/bin/pqvolt":          release.FamilyRelease,
		"/usr/local/bin/nvolt":           release.FamilyRelease,
		`C:\bin\pqvolt.exe`:              release.FamilyRelease,
		"/opt/PQVOLT.EXE":                release.FamilyRelease,
		"/home/u/bin/pqvolt-dev":         release.FamilyDev,
		"/home/u/bin/pqvolt-dev.exe":     release.FamilyDev,
		"pqvolt-dev":                     release.FamilyDev,
		"/usr/local/bin/../bin/./pqvolt": release.FamilyRelease,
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
