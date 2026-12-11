package mobile

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	git "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/object"
)

// Review 25.4 C-H1, C-M1, C-L1: a repo must not make the app read or write
// outside its clone.

func skipNoSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
}

// C-H1: commit 1 has x -> ../.. (the clone's dataDir); commit 2 replaces x
// by a directory. Sync must not write through the link.
func TestSyncRefusesSymlinkEscape(t *testing.T) {
	skipNoSymlinks(t)
	_, lm := laptop(t)
	url := newRemote(t, "symv", func(d string) {
		seedVault(t, d, false, lm)
	})
	data := t.TempDir()
	c := NewClient(data, "")
	id, err := c.AddRepo(url)
	if err != nil {
		t.Fatal(err)
	}
	// The link arrives with a later commit (and the clone already has it,
	// e.g. made before this check existed).
	if err := os.Symlink("../..", filepath.Join(c.repoDir(id), "x")); err != nil {
		t.Fatal(err)
	}
	w := t.TempDir()
	run := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = w
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	run("clone", "-q", url, ".")
	os.MkdirAll(filepath.Join(w, "x"), 0o755)
	for i := 0; i < 20; i++ {
		os.WriteFile(filepath.Join(w, "x", fmt.Sprintf("pwned%d", i)), []byte("owned\n"), 0o644)
	}
	run("add", "-A")
	run("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "dir")
	// no detached auto-maintenance in the bare repo (see rewriteRemote)
	run("--git-dir", strings.TrimPrefix(url, "file://"), "config", "receive.autogc", "false")
	run("push", "-q", "origin", "HEAD")
	if err := c.Sync(id); !errors.Is(err, errLink) {
		t.Fatalf("sync through a link: %v", err)
	}
	for i := 0; i < 20; i++ {
		if _, err := os.Stat(filepath.Join(data, fmt.Sprintf("pwned%d", i))); err == nil {
			t.Fatalf("file written into dataDir through the link")
		}
	}
}

// A clone whose vault area holds a link is refused at add.
func TestAddRefusesRepoWithSymlink(t *testing.T) {
	skipNoSymlinks(t)
	_, lm := laptop(t)
	url := newRemote(t, "symadd", func(d string) {
		seedVault(t, d, false, lm)
		if err := os.Symlink("../..", filepath.Join(d, "x")); err != nil {
			t.Fatal(err)
		}
	})
	c := NewClient(t.TempDir(), "")
	if _, err := c.AddRepo(url); !errors.Is(err, errLink) || !strings.Contains(err.Error(), "x is a symbolic link") {
		t.Fatalf("add: %v", err)
	}
	if out, _ := c.ListRepos(); out != "[]" {
		t.Fatalf("repo registered: %s", out)
	}
}

// C-M1: .nvolt or machines/ and a project dir linked to another clone.
func TestAddRefusesVaultSymlinkToOtherClone(t *testing.T) {
	skipNoSymlinks(t)
	e := setupOrg(t, true)
	for _, links := range [][]string{{".nvolt"}, {"machines", "demo"}} {
		url := newRemote(t, "evil-"+links[0], func(d string) {
			for _, n := range links {
				target := "../" + e.phID + "/" + n
				if n == ".nvolt" {
					target = "../" + e.phID + "/demo"
				}
				if err := os.Symlink(target, filepath.Join(d, n)); err != nil {
					t.Fatal(err)
				}
			}
		})
		if _, err := e.phone.AddRepo(url); !errors.Is(err, errLink) {
			t.Fatalf("%v: add: %v", links, err)
		}
	}
	// A link that appears in the clone later (an older app's clone) stops
	// every operation on that repo.
	if err := os.Symlink("../x", filepath.Join(e.phone.repoDir(e.phID), "demo", "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := e.phone.ListEnvs(e.phID, "demo"); !errors.Is(err, errLink) {
		t.Fatalf("list with a link: %v", err)
	}
}

// pushTreeEntry makes a commit on the remote head whose root tree gets the
// entry top/[mid/]leaf built by hand (names git itself refuses).
func pushTreeEntry(t *testing.T, url, top, mid, leaf string, mode filemode.FileMode) {
	t.Helper()
	r, err := git.PlainOpen(strings.TrimPrefix(url, "file://"))
	if err != nil {
		t.Fatal(err)
	}
	head, err := r.Reference(plumbing.NewBranchReferenceName("master"), true)
	if err != nil {
		t.Fatal(err)
	}
	hc, _ := r.CommitObject(head.Hash())
	root, _ := hc.Tree()
	store := func(o interface {
		Encode(plumbing.EncodedObject) error
	}) plumbing.Hash {
		obj := r.Storer.NewEncodedObject()
		if err := o.Encode(obj); err != nil {
			t.Fatal(err)
		}
		h, err := r.Storer.SetEncodedObject(obj)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	blob := r.Storer.NewEncodedObject()
	blob.SetType(plumbing.BlobObject)
	bw, _ := blob.Writer()
	bw.Write([]byte("../.."))
	bw.Close()
	bh, _ := r.Storer.SetEncodedObject(blob)
	cur := store(&object.Tree{Entries: []object.TreeEntry{{Name: leaf, Mode: mode, Hash: bh}}})
	if mid != "" {
		cur = store(&object.Tree{Entries: []object.TreeEntry{{Name: mid, Mode: filemode.Dir, Hash: cur}}})
	}
	ents := append([]object.TreeEntry{}, root.Entries...)
	ents = append(ents, object.TreeEntry{Name: top, Mode: filemode.Dir, Hash: cur})
	sort.Slice(ents, func(i, j int) bool { return ents[i].Name < ents[j].Name })
	nt := store(&object.Tree{Entries: ents})
	sig := object.Signature{Name: "t", Email: "t@t", When: time.Now()}
	ch := store(&object.Commit{Author: sig, Committer: sig, Message: "evil", TreeHash: nt, ParentHashes: []plumbing.Hash{hc.Hash}})
	if err := r.Storer.SetReference(plumbing.NewHashReference(head.Name(), ch)); err != nil {
		t.Fatal(err)
	}
}

// C-L1: '..' / '.git' tree entries, and a symlink entry, give a clear error
// and write nothing.
func TestSyncRefusesBadTreeEntries(t *testing.T) {
	for _, tc := range []struct{ top, mid, leaf string }{{"..", "..", "pwned"}, {".git", "", "pwned"}, {"zz", "", "link"}} {
		e := setupOrg(t, false)
		mode := filemode.Regular
		if tc.leaf == "link" {
			mode = filemode.Symlink
		}
		pushTreeEntry(t, e.url, tc.top, tc.mid, tc.leaf, mode)
		err := e.phone.Sync(e.phID)
		if err == nil {
			t.Fatalf("%s: sync accepted", tc.top)
		}
		if tc.leaf == "link" && !errors.Is(err, errLink) {
			t.Fatalf("symlink entry: %v", err)
		}
		if _, serr := os.Lstat(filepath.Join(e.phone.repoDir(e.phID), "zz", "link")); serr == nil {
			t.Fatal("link written")
		}
		if _, serr := os.Stat(filepath.Join(e.phone.dataDir, "pwned")); serr == nil {
			t.Fatal("written outside the clone")
		}
		if _, serr := os.Stat(filepath.Join(e.phone.repoDir(e.phID), ".git", "pwned")); serr == nil {
			t.Fatal("written into .git")
		}
	}
}

func TestCheckRepoPath(t *testing.T) {
	for _, p := range []string{"", "/a", "a//b", "a/./b", "../a", "a/..", ".git/x", "a/.GIT/x", "a\\b", "a/\x01b"} {
		if checkRepoPath(p) == nil {
			t.Errorf("%q accepted", p)
		}
	}
	for _, p := range []string{"a", "demo/secrets/default/K.enc.json", ".nvolt/.nvolt/machines/m.json", "a/.gitignore"} {
		if err := checkRepoPath(p); err != nil {
			t.Errorf("%q: %v", p, err)
		}
	}
}
