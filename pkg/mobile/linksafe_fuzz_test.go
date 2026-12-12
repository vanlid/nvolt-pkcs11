package mobile

import (
	"strings"
	"testing"
)

// FuzzCheckRepoPath: an accepted path never has a "..", "." or ".git"
// component, a backslash or a leading "/".
func FuzzCheckRepoPath(f *testing.F) {
	for _, s := range []string{"a/b", "../x", ".git/config", "a/.GIT/x", "demo/secrets/default/K.enc.json", "a\\b", "/x"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, p string) {
		if checkRepoPath(p) != nil {
			return
		}
		if strings.HasPrefix(p, "/") || strings.ContainsRune(p, '\\') {
			t.Fatalf("accepted %q", p)
		}
		for _, c := range strings.Split(p, "/") {
			if c == "" || c == "." || c == ".." || strings.EqualFold(c, ".git") {
				t.Fatalf("accepted %q", p)
			}
		}
	})
}
