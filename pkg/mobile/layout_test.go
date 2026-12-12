package mobile

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/model"
)

// 25.3 project-vault layout (github-runners finding 2026-12-06): the CLI, like
// upstream nvolt, keeps a project vault at <repo>/.nvolt/.nvolt/; the apps
// read and write that layout, and still read and write a vault whose content
// sits directly in <repo>/.nvolt/ (the apps' pre-25.3 layout), in place.

// projectVaultRoundTrip adds the vault at url on a laptop client and a phone
// client and runs the app operations that read and write a project vault:
// list, unlock, reveal, join, grant, put, push. It returns a fresh clone of
// the result.
func projectVaultRoundTrip(t *testing.T, url string, li *identity) string {
	t.Helper()
	lap := NewClient(t.TempDir(), "")
	lapID, err := lap.AddRepo(url)
	if err != nil {
		t.Fatal(err)
	}
	if k := repoKind(t, lap, lapID); k != kindProject {
		t.Fatalf("kind %q, want %q", k, kindProject)
	}
	if p := js(t)(lap.ListProjects(lapID)); len(p) != 1 || p[0] != "" {
		t.Fatalf("projects %v", p)
	}
	if e := js(t)(lap.ListEnvs(lapID, "")); len(e) != 1 || e[0] != "default" {
		t.Fatalf("envs %v", e)
	}
	if k := js(t)(lap.ListKeys(lapID, "", "default")); len(k) != 1 || k[0] != "API_KEY" {
		t.Fatalf("keys %v", k)
	}
	if !strings.Contains(mustStr(t)(lap.ListMachines(lapID)), `"laptop"`) {
		t.Fatal("laptop machine not listed")
	}
	if err := lap.Unlock(lapID, "", "default", li.id, li.ck, li.s, li.blob); err != nil {
		t.Fatal(err)
	}
	if v := mustStr(t)(lap.Reveal(lapID, "", "default", "API_KEY")); v != "v1" {
		t.Fatalf("API_KEY = %q", v)
	}

	phone := NewClient(t.TempDir(), "")
	phID, err := phone.AddRepo(url)
	if err != nil {
		t.Fatal(err)
	}
	pi := &identity{id: "phone", ck: newP256(t), s: softSealer(t)}
	if pi.blob, err = phone.Join(phID, pi.id, "Pixel", pi.ck, pi.s); err != nil {
		t.Fatal(err)
	}
	if err := lap.Sync(lapID); err != nil {
		t.Fatal(err)
	}
	if err := lap.Grant(lapID, "", "default", pi.id); err != nil {
		t.Fatal(err)
	}
	if err := lap.Put(lapID, "", "default", "NEW_KEY", "n1"); err != nil {
		t.Fatal(err)
	}
	if err := lap.Push(lapID, "grant phone, NEW_KEY"); err != nil {
		t.Fatal(err)
	}
	if err := phone.Sync(phID); err != nil {
		t.Fatal(err)
	}
	if err := phone.Unlock(phID, "", "default", pi.id, pi.ck, pi.s, pi.blob); err != nil {
		t.Fatal(err)
	}
	if v := mustStr(t)(phone.Reveal(phID, "", "default", "NEW_KEY")); v != "n1" {
		t.Fatalf("phone NEW_KEY = %q", v)
	}
	return fresh(t, url)
}

func repoKind(t *testing.T, c *Client, id string) string {
	t.Helper()
	s := mustStr(t)(c.ListRepos())
	var rs []struct{ ID, Kind string }
	if err := json.Unmarshal([]byte(s), &rs); err != nil {
		t.Fatal(err)
	}
	for _, r := range rs {
		if r.ID == id {
			return r.Kind
		}
	}
	t.Fatalf("repo %s not in %s", id, s)
	return ""
}

func mustStr(t *testing.T) func(string, error) string {
	t.Helper()
	return func(s string, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
}

// entries lists the names in dir.
func entries(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}

// TestProjectVaultCLILayout: a vault exactly as the CLI writes it
// (<repo>/.nvolt/.nvolt/) is read and written by the apps in that layout, and
// what the apps write is where the CLI's own path code looks.
func TestProjectVaultCLILayout(t *testing.T) {
	li, lm := laptop(t)
	url := newRemote(t, "proj", func(d string) { seedVault(t, d, true, lm) })
	obs := projectVaultRoundTrip(t, url, li)

	if got := strings.Join(entries(t, filepath.Join(obs, ".nvolt")), ","); got != ".nvolt" {
		t.Fatalf("<repo>/.nvolt holds %s, want only .nvolt (nothing written beside the CLI layout)", got)
	}
	cli := vault.GetVaultPaths(filepath.Join(obs, vault.NvoltDir), "") // the CLI's view, run in the repo
	for _, p := range []string{
		cli.GetMachineInfoPath("phone"),
		filepath.Join(cli.Machines, model.MarkerFileName),
		cli.GetWrappedKeyPath("default", "phone"),
		cli.GetSecretFilePath("default", "NEW_KEY"),
	} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("not where the CLI looks: %v", err)
		}
	}
}

// TestProjectVaultFlatLayout: a vault whose content sits directly in
// <repo>/.nvolt/ (the apps' pre-25.3 layout) keeps working, in place: the
// apps neither move it nor start a second vault in .nvolt/.nvolt/.
func TestProjectVaultFlatLayout(t *testing.T) {
	li, lm := laptop(t)
	url := newRemote(t, "proj", func(d string) { seedFlatProjectVault(t, d, lm) })
	obs := projectVaultRoundTrip(t, url, li)

	if _, err := os.Stat(filepath.Join(obs, ".nvolt", ".nvolt")); !os.IsNotExist(err) {
		t.Fatalf("flat vault grew a .nvolt/.nvolt: %v", err)
	}
	for _, p := range []string{
		filepath.Join(obs, ".nvolt", "machines", "phone.json"),
		filepath.Join(obs, ".nvolt", "wrapped_keys", "default", "phone.json"),
		filepath.Join(obs, ".nvolt", "secrets", "default", "NEW_KEY.enc.json"),
	} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("flat vault not written in place: %v", err)
		}
	}
}

// TestProjectVaultRoot pins the detection order.
func TestProjectVaultRoot(t *testing.T) {
	dir := t.TempDir()
	mk := func(p ...string) {
		if err := os.MkdirAll(filepath.Join(append([]string{dir}, p...)...), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mk(".nvolt", "machines")
	if got, want := projectRoot(dir), filepath.Join(dir, ".nvolt"); got != want {
		t.Fatalf("flat: %s, want %s", got, want)
	}
	// Both present: the CLI layout wins (a stray flat machines/ next to it,
	// e.g. from a pre-25.3 app join on a CLI vault, is ignored, not moved).
	mk(".nvolt", ".nvolt", "machines")
	if got, want := projectRoot(dir), filepath.Join(dir, ".nvolt", ".nvolt"); got != want {
		t.Fatalf("nested: %s, want %s", got, want)
	}
}

// TestVaultPathNested: repo-relative paths in the CLI layout map to project
// "" like the flat ones (sync's rotation check uses this).
func TestVaultPathNested(t *testing.T) {
	for _, p := range []string{
		".nvolt/.nvolt/wrapped_keys/prod/m.json",
		".nvolt/wrapped_keys/prod/m.json",
	} {
		proj, area, env, ok := vaultPath(p)
		if !ok || proj != "" || area != "wrapped_keys" || env != "prod" {
			t.Errorf("%s: %q %q %q %v", p, proj, area, env, ok)
		}
	}
	if proj, _, env, ok := vaultPath("demo/secrets/prod/K.enc.json"); !ok || proj != "demo" || env != "prod" {
		t.Errorf("org path: %q %q %v", proj, env, ok)
	}
	if _, _, _, ok := vaultPath(".nvolt/.nvolt/machines/m.json"); ok {
		t.Error("machines path accepted")
	}
}

// TestProjectVaultLayoutSwitchLocks: a sync that brings a .nvolt/.nvolt/ into
// a flat project vault switches the content root, so the keys unlocked from
// the flat vault must not be used on the other vault (a Put would write a
// secret encrypted with the wrong master key into it).
func TestProjectVaultLayoutSwitchLocks(t *testing.T) {
	li, lm := laptop(t)
	url := newRemote(t, "proj", func(d string) { seedFlatProjectVault(t, d, lm) })
	c := NewClient(t.TempDir(), "")
	id, err := c.AddRepo(url)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Unlock(id, "", "default", li.id, li.ck, li.s, li.blob); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "cli")
	cliGit(t, filepath.Dir(other), "clone", "-q", strings.TrimPrefix(url, "file://"), other)
	if err := os.MkdirAll(filepath.Join(other, ".nvolt", ".nvolt", "machines"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(other, ".nvolt", ".nvolt", "machines", "x.json"), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cliGit(t, other, "add", "-A")
	cliGit(t, other, "commit", "-qm", "cli layout")
	cliGit(t, other, "push", "-q", "origin", "HEAD")
	if err := c.Sync(id); err != nil {
		t.Fatal(err)
	}
	if err := c.Put(id, "", "default", "NEW_KEY", "n1"); err == nil {
		t.Fatal("Put with the flat vault's key into the .nvolt/.nvolt vault")
	}
}
