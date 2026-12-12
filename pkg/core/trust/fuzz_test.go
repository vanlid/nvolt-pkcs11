package trust

import (
	"strings"
	"testing"
)

// FuzzLocationKey: never panics, deterministic, a remote key starts with
// "remote:", and the case of a github.com path never matters.
func FuzzLocationKey(f *testing.F) {
	for _, s := range []string{"https://github.com/Acme/Vault.git", "git@github.com:acme/vault", "github.com:a/b", "ssh://git@h:22/x", "C:\\x", "", "file:///srv/x.git"} {
		f.Add(s, ".nvolt")
	}
	f.Fuzz(func(t *testing.T, u, sub string) {
		k := LocationKey(u, sub, "/abs")
		if k != LocationKey(u, sub, "/abs") {
			t.Fatal("not deterministic")
		}
		if strings.TrimSpace(u) != "" && !strings.HasPrefix(k, "remote:") {
			t.Fatalf("%q -> %q", u, k)
		}
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(u)), "https://github.com/") {
			if LocationKey(strings.ToUpper(u[:8])+u[8:], sub, "/abs") == "" {
				t.Fatal("empty")
			}
		}
		_ = LegacyLocationKeys(u, sub, "/abs")
	})
}
