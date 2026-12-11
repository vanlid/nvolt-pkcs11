package git

import (
	"path/filepath"
	"testing"
)

func TestRemoteURL(t *testing.T) {
	f := newRaceFixture(t, false)
	got, err := RemoteURL(f.a)
	if err != nil {
		t.Fatal(err)
	}
	if got != f.bare {
		t.Fatalf("RemoteURL = %q, want %q", got, f.bare)
	}
	plain := t.TempDir()
	run(t, plain, "init", "-q")
	if got, err := RemoteURL(plain); err != nil || got != "" {
		t.Fatalf("no remote: %q, %v", got, err)
	}
	if got, err := RemoteURL(t.TempDir()); err != nil || got != "" {
		t.Fatalf("not a repo: %q, %v", got, err)
	}
}

func TestFileRevisionsAndShow(t *testing.T) {
	dir := t.TempDir()
	run(t, dir, "init", "-q")
	run(t, dir, "config", "user.name", "t")
	run(t, dir, "config", "user.email", "t@example.invalid")
	run(t, dir, "config", "commit.gpgsign", "false")
	rel := "app/wrapped_keys/prod/m.json"
	contents := []string{"one\n", "two\n", "three\n"}
	for _, c := range contents {
		write(t, filepath.Join(dir, filepath.FromSlash(rel)), c)
		write(t, filepath.Join(dir, "other"), c+c)
		run(t, dir, "add", "-A")
		run(t, dir, "commit", "-qm", c)
	}
	// a commit that does not touch the file
	write(t, filepath.Join(dir, "other"), "x\n")
	run(t, dir, "add", "-A")
	run(t, dir, "commit", "-qm", "other")

	revs, err := FileRevisions(dir, rel)
	if err != nil {
		t.Fatal(err)
	}
	if len(revs) != 3 {
		t.Fatalf("revisions %v, want 3", revs)
	}
	for i, rev := range revs {
		b, err := ShowFile(dir, rev, rel)
		if err != nil {
			t.Fatal(err)
		}
		if want := contents[len(contents)-1-i]; string(b) != want {
			t.Fatalf("rev %d: %q, want %q (newest first)", i, b, want)
		}
	}
	if revs, err := FileRevisions(dir, "missing.json"); err != nil || len(revs) != 0 {
		t.Fatalf("missing file: %v, %v", revs, err)
	}
	if _, err := ShowFile(dir, revs[0], "missing.json"); err == nil {
		t.Fatal("ShowFile of a missing path must fail")
	}
}

func TestTopLevelAndTreeFiles(t *testing.T) {
	dir := t.TempDir()
	run(t, dir, "init", "-q")
	run(t, dir, "config", "user.name", "t")
	run(t, dir, "config", "user.email", "t@example.invalid")
	run(t, dir, "config", "commit.gpgsign", "false")
	write(t, filepath.Join(dir, "a", "b", "c.json"), "1\n")
	write(t, filepath.Join(dir, "a", "d.json"), "2\n")
	run(t, dir, "add", "-A")
	run(t, dir, "commit", "-qm", "c")
	top, err := TopLevel(filepath.Join(dir, "a"))
	if err != nil || top == "" {
		t.Fatalf("TopLevel: %q, %v", top, err)
	}
	if top, err := TopLevel(t.TempDir()); err != nil || top != "" {
		t.Fatalf("not a repo: %q, %v", top, err)
	}
	files, err := TreeFiles(dir, "HEAD", "a/b")
	if err != nil || len(files) != 1 || files[0] != "a/b/c.json" {
		t.Fatalf("TreeFiles: %v, %v", files, err)
	}
}
