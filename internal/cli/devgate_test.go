package cli

import "testing"

func TestIsDevInstall(t *testing.T) {
	for exe, want := range map[string]bool{
		"/usr/local/bin/pqvolt-dev":     true,
		"/home/u/bin/pqvolt-dev.exe":    true,
		"/usr/local/bin/pqvolt":         false,
		"/usr/local/bin/nvolt":          false,
		"/tmp/go-build123/cli.test":     false,
		"/usr/local/bin/pqvolt-dev-old": false,
	} {
		if got := isDevInstall(exe); got != want {
			t.Errorf("isDevInstall(%s) = %v", exe, got)
		}
	}
	// The test binary (cli.test) is not a dev install.
	if runningDevInstall() {
		t.Fatal("test binary counted as a dev install")
	}
}
