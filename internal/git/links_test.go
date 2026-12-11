package git

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Review 25.4 C-H1 (CLI side): a pull that brings a symbolic link is
// refused, naming it, and every later pull refuses again.
func TestSafePullRefusesSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	f := newRaceFixture(t, false)
	run(t, f.b, "pull", "-q", "--rebase")
	if err := os.Symlink("../..", filepath.Join(f.b, "app", "evil")); err != nil {
		t.Fatal(err)
	}
	run(t, f.b, "add", "-A")
	run(t, f.b, "commit", "-qm", "link")
	run(t, f.b, "push", "-q", "origin", "HEAD")
	for i := 0; i < 2; i++ {
		err := SafePull(f.a)
		if !errors.Is(err, ErrLink) || !strings.Contains(err.Error(), "app/evil") {
			t.Fatalf("pull %d: %v", i, err)
		}
	}
	if err := Clone(f.bare, filepath.Join(t.TempDir(), "c")); !errors.Is(err, ErrLink) {
		t.Fatalf("clone: %v", err)
	}
	if err := CheckNoLinks(f.b); !errors.Is(err, ErrLink) {
		t.Fatal(err)
	}
	if err := CheckNoLinks(filepath.Join(t.TempDir(), "absent")); err != nil {
		t.Fatal(err)
	}
}
