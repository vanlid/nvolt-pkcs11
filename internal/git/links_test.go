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

// Review rc1 M9: the link is refused BEFORE the work tree moves: after the
// refused pull, HEAD is unchanged and the link is not in the work tree, so
// commands that read without pulling never follow it.
func TestPullRefusesLinkBeforeWorkTree(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	f := newRaceFixture(t, false)
	run(t, f.b, "pull", "-q", "--rebase")
	before := revParse(t, f.a, "HEAD")
	if err := os.Symlink("../..", filepath.Join(f.b, "app", "evil")); err != nil {
		t.Fatal(err)
	}
	run(t, f.b, "add", "-A")
	run(t, f.b, "commit", "-qm", "link")
	run(t, f.b, "push", "-q", "origin", "HEAD")
	if err := SafePull(f.a); !errors.Is(err, ErrLink) || !strings.Contains(err.Error(), "app/evil") {
		t.Fatalf("pull: %v", err)
	}
	if after := revParse(t, f.a, "HEAD"); after != before {
		t.Fatalf("HEAD moved: %s -> %s", before, after)
	}
	if _, err := os.Lstat(filepath.Join(f.a, "app", "evil")); !os.IsNotExist(err) {
		t.Fatalf("link reached the work tree: %v", err)
	}
	if err := CheckNoLinks(f.a); err != nil {
		t.Fatal(err)
	}
}

// A submodule (gitlink, mode 160000) in the fetched tree is refused too.
func TestCheckTreeNoLinksSubmodule(t *testing.T) {
	f := newRaceFixture(t, false)
	run(t, f.b, "pull", "-q", "--rebase")
	head := revParse(t, f.b, "HEAD")
	run(t, f.b, "update-index", "--add", "--cacheinfo", "160000,"+head+",app/sub")
	run(t, f.b, "commit", "-qm", "sub")
	if err := CheckTreeNoLinks(f.b, "HEAD"); !errors.Is(err, ErrLink) || !strings.Contains(err.Error(), "submodule") {
		t.Fatalf("submodule: %v", err)
	}
	if err := CheckTreeNoLinks(f.b, "HEAD~1"); err != nil {
		t.Fatal(err)
	}
}

func revParse(t *testing.T, dir, rev string) string {
	t.Helper()
	s, err := gitOut(dir, "rev-parse", rev)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Review rc1 L18: a repo URL or path starting with "-" is never an option.
func TestCloneURLNeverAnOption(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses touch")
	}
	marker := filepath.Join(t.TempDir(), "pwned")
	err := Clone("--upload-pack=touch "+marker, filepath.Join(t.TempDir(), "c"))
	if err == nil {
		t.Fatal("clone of an option-like URL succeeded")
	}
	if _, serr := os.Stat(marker); serr == nil {
		t.Fatal("the URL ran as --upload-pack")
	}
}
